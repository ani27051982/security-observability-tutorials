// Lesson 04 (Java) test helper: a JWKS endpoint in the test JVM and tokens signed with keys made here.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.resourceserver;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;

final class TestIdp implements AutoCloseable {
    final HttpServer server;
    final String url;
    final List<RSAKey> published = new CopyOnWriteArrayList<>();
    final AtomicInteger jwksHits = new AtomicInteger();
    volatile boolean down;

    TestIdp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        url = "http://127.0.0.1:" + server.getAddress().getPort();
        server.createContext("/jwks", ex -> {
            jwksHits.incrementAndGet();
            List<JWK> keys = published.stream().map(k -> (JWK) k.toPublicJWK()).toList();
            byte[] body = new JWKSet(keys).toString().getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(down ? 503 : 200, body.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(body);
            }
        });
        server.start();
    }

    static RSAKey newKey(String kid) {
        try {
            return new RSAKeyGenerator(2048).keyID(kid).generate();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Claims of a good token from this issuer for orders-api; {@code changes} overrides (null removes). */
    JWTClaimsSet claims(Map<String, Object> changes) {
        Instant now = Instant.now();
        JWTClaimsSet.Builder b = new JWTClaimsSet.Builder().issuer(url).audience("orders-api").subject("svc-1")
                .issueTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(300)))
                .claim("azp", "orders-reader").claim("scope", "orders.read").claim("typ", "Bearer");
        changes.forEach(b::claim);
        return b.build();
    }

    static String sign(RSAKey key, JWTClaimsSet claims) {
        return sign(key, claims, null);
    }

    static String sign(RSAKey key, JWTClaimsSet claims, String type) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID())
                    .type(type == null ? null : new JOSEObjectType(type)).build(), claims);
            jwt.sign(new RSASSASigner(key));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
