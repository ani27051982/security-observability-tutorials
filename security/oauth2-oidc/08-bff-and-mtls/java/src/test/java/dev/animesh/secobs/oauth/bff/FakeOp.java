// Lesson 08 (Java) test helper: an OpenID provider in the test JVM (JDK HttpServer on 127.0.0.1):
// /protocol/openid-connect/{token,certs,userinfo} with a key made in the test.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.bff;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import tools.jackson.databind.json.JsonMapper;

final class FakeOp implements AutoCloseable {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    final RSAKey key;
    final HttpServer server;
    final String issuer;
    final List<Map<String, String>> tokenRequests = new CopyOnWriteArrayList<>();
    /** The answer to a token request; null breaks the connection instead. */
    volatile Function<Map<String, String>, Map<String, Object>> tokenResponse = form -> Map.of("error", "invalid_grant");
    volatile Map<String, Object> userinfo = Map.of();

    FakeOp() throws IOException, JOSEException {
        key = new RSAKeyGenerator(2048).keyID("fake-op-1").generate();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        issuer = "http://127.0.0.1:" + server.getAddress().getPort() + "/realms/test";
        String oidc = "/realms/test/protocol/openid-connect";
        server.createContext(oidc + "/token", ex -> {
            Map<String, String> form = parse(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            tokenRequests.add(form);
            Map<String, Object> body = tokenResponse.apply(form);
            if (body == null) {
                ex.close(); // the connection breaks before an answer
                return;
            }
            send(ex, body.containsKey("error") ? 400 : 200, body);
        });
        server.createContext(oidc + "/certs", ex -> send(ex, 200, new JWKSet(key.toPublicJWK()).toJSONObject()));
        server.createContext(oidc + "/userinfo", ex -> send(ex, 200, userinfo));
        server.start();
    }

    /** An ID token from this provider: iss, aud, sub, iat, exp, plus the extra claims. */
    String idToken(String audience, String subject, Map<String, Object> extra) {
        Instant now = Instant.now();
        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder().issuer(issuer).audience(audience).subject(subject)
                .issueTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(300)));
        extra.forEach(claims::claim);
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(),
                    claims.build());
            jwt.sign(new RSASSASigner(key));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    static Map<String, String> parse(String query) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String pair : query.split("&")) {
            int i = pair.indexOf('=');
            if (i > 0) {
                out.put(URLDecoder.decode(pair.substring(0, i), StandardCharsets.UTF_8),
                        URLDecoder.decode(pair.substring(i + 1), StandardCharsets.UTF_8));
            }
        }
        return out;
    }

    private static void send(HttpExchange ex, int status, Object body) throws IOException {
        byte[] bytes = JSON.writeValueAsBytes(body);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
