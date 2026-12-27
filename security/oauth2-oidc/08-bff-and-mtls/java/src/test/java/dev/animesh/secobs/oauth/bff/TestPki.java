// Lesson 08 (Java) test helper: a CA, a server and a client certificate made with keytool at test time,
// and an HTTPS server in the test JVM that requires a client certificate.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.bff;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManagerFactory;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;

final class TestPki {
    final Path dir;
    final String password; // random per run: nothing to leak

    TestPki() throws IOException, InterruptedException {
        dir = Files.createTempDirectory("lesson08-pki");
        byte[] b = new byte[12];
        new SecureRandom().nextBytes(b);
        password = HexFormat.of().formatHex(b);
        keytool("-genkeypair", "-alias", "ca", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=lesson08 test CA",
                "-ext", "bc:c", "-validity", "1", "-keystore", "ca.p12");
        keytool("-exportcert", "-alias", "ca", "-rfc", "-file", "ca.pem", "-keystore", "ca.p12");
        keytool("-importcert", "-noprompt", "-alias", "ca", "-file", "ca.pem", "-keystore", "trust.p12");
        leaf("server", "san=ip:127.0.0.1,dns:localhost", "serverAuth");
        leaf("bff", "san=uri:spiffe://secobs.test/bff", "clientAuth");
    }

    private void leaf(String name, String san, String eku) throws IOException, InterruptedException {
        String store = name + ".p12";
        keytool("-genkeypair", "-alias", name, "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=" + name,
                "-validity", "1", "-keystore", store);
        keytool("-certreq", "-alias", name, "-file", name + ".csr", "-keystore", store);
        keytool("-gencert", "-alias", "ca", "-infile", name + ".csr", "-outfile", name + ".pem", "-rfc", "-validity", "1",
                "-ext", san, "-ext", "eku=" + eku, "-keystore", "ca.p12");
        keytool("-importcert", "-noprompt", "-alias", "ca", "-file", "ca.pem", "-keystore", store);
        keytool("-importcert", "-alias", name, "-file", name + ".pem", "-keystore", store);
    }

    private void keytool(String... args) throws IOException, InterruptedException {
        List<String> cmd = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "keytool").toString()));
        cmd.addAll(List.of(args));
        cmd.addAll(List.of("-storetype", "PKCS12", "-storepass", password));
        Process p = new ProcessBuilder(cmd).directory(dir.toFile()).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (p.waitFor() != 0) {
            throw new IOException("keytool " + String.join(" ", args) + " failed: " + out);
        }
    }

    KeyStore load(String file) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = new FileInputStream(dir.resolve(file).toFile())) {
            ks.load(in, password.toCharArray());
        }
        return ks;
    }

    /** An HTTPS orders service that needs a client certificate; answers with the caller's SAN URI. */
    HttpsServer ordersServer(List<String> bearers, java.util.concurrent.atomic.AtomicBoolean failing,
                              java.util.concurrent.atomic.AtomicLong delayMs) throws Exception {
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(load("server.p12"), password.toCharArray());
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(load("trust.p12"));
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(ctx) {
            @Override
            public void configure(HttpsParameters params) {
                SSLParameters p = ctx.getDefaultSSLParameters();
                p.setNeedClientAuth(true);
                params.setSSLParameters(p);
            }
        });
        server.setExecutor(java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()); // a slow answer blocks no other
        server.createContext("/orders", ex -> {
            SSLSession session = ((HttpsExchange) ex).getSSLSession();
            String caller;
            try {
                caller = String.valueOf(((java.security.cert.X509Certificate) session.getPeerCertificates()[0])
                        .getSubjectAlternativeNames().iterator().next().get(1));
            } catch (Exception e) {
                caller = "unknown";
            }
            bearers.add(ex.getRequestHeaders().getFirst("Authorization"));
            byte[] body = ("{\"orders\":[{\"id\":1}],\"caller\":\"" + caller + "\"}").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            java.util.concurrent.locks.LockSupport.parkNanos(delayMs.get() * 1_000_000);
            ex.sendResponseHeaders(failing.get() ? 500 : 200, body.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(body);
            }
        });
        server.start();
        return server;
    }

    static List<String> newLog() {
        return new CopyOnWriteArrayList<>();
    }
}
