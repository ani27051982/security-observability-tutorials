// Test-only servers: fake metadata on 127.0.0.1, a "public" CDN on 127.0.0.2 with redirects.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.ssrf;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

final class LabServers implements AutoCloseable {
    static final String CREDS_PATH = "/latest/meta-data/iam/security-credentials/lab-role";
    final HttpServer meta;
    final HttpServer cdn;
    final AtomicInteger counted = new AtomicInteger();

    LabServers() throws IOException {
        meta = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        meta.createContext(CREDS_PATH, ex -> send(ex, 200, "{\"AccessKeyId\":\"LAB-FAKE-ACCESS-KEY\"}", null));
        meta.start();
        cdn = HttpServer.create(new InetSocketAddress("127.0.0.2", 0), 0);
        cdn.createContext("/logo.txt", ex -> send(ex, 200, "public logo bytes", null));
        cdn.createContext("/hop", ex -> send(ex, 302, "", "/logo.txt"));
        cdn.createContext("/loop", ex -> send(ex, 302, "", "/loop"));
        cdn.createContext("/big", ex -> send(ex, 200, "x".repeat(200_000), null));
        cdn.createContext("/redirect", ex -> send(ex, 302, "", metaUrl()));
        cdn.createContext("/drip", LabServers::drip);
        cdn.createContext("/choices", ex -> send(ex, 300, "pick one yourself", null));
        cdn.createContext("/empty", ex -> {
            ex.sendResponseHeaders(204, -1);
            ex.close();
        });
        cdn.createContext("/counted", ex -> {
            counted.incrementAndGet();
            send(ex, 200, "ok", null);
        });
        cdn.start();
    }

    String metaUrl() {
        return "http://127.0.0.1:" + meta.getAddress().getPort() + CREDS_PATH;
    }

    int cdnPort() {
        return cdn.getAddress().getPort();
    }

    private static void send(com.sun.net.httpserver.HttpExchange ex, int code, String body, String location) throws IOException {
        if (location != null) {
            ex.getResponseHeaders().add("Location", location);
        }
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(code, b.length == 0 ? -1 : b.length);
        if (b.length > 0) {
            ex.getResponseBody().write(b);
        }
        ex.close();
    }

    /** One byte every 200 ms for 30 s: each read is fast, the whole reply is not. */
    private static void drip(com.sun.net.httpserver.HttpExchange ex) throws IOException {
        ex.sendResponseHeaders(200, 150);
        try (ex) {
            for (int i = 0; i < 150; i++) {
                ex.getResponseBody().write('x');
                ex.getResponseBody().flush();
                Thread.sleep(200);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @Override
    public void close() {
        meta.stop(0);
        cdn.stop(0);
    }
}
