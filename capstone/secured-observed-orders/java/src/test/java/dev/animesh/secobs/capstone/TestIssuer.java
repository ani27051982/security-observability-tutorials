/*
 * An in-memory OIDC issuer for tests: an RSA key generated at test time, its JWKS served by the
 * JDK's HttpServer, and tokens shaped like Keycloak's. Nothing here is a fixed secret.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

final class TestIssuer {

    static final String ISSUER = "http://issuer.test/realms/orders";
    static final String AUDIENCE = "orders-api";
    static final TestIssuer INSTANCE = new TestIssuer();

    final RSAKey key;
    final HttpServer server;

    private TestIssuer() {
        try {
            key = new RSAKeyGenerator(2048).keyID("test-key-1").keyUse(KeyUse.SIGNATURE).generate();
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            byte[] jwks = new JWKSet(key.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
            server.createContext("/certs", ex -> {
                ex.getResponseHeaders().add("Content-Type", "application/json");
                ex.sendResponseHeaders(200, jwks.length);
                ex.getResponseBody().write(jwks);
                ex.close();
            });
            server.start();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    String jwksUri() {
        return "http://127.0.0.1:" + server.getAddress().getPort() + "/certs";
    }

    static String subject(String user) {
        return UUID.nameUUIDFromBytes(user.getBytes(StandardCharsets.UTF_8)).toString();
    }

    String token(String user, String scope, List<String> roles, long lifetimeS, Map<String, Object> extra) {
        try {
            long now = System.currentTimeMillis();
            JWTClaimsSet.Builder c = new JWTClaimsSet.Builder().issuer(ISSUER).audience(AUDIENCE)
                    .subject(subject(user)).claim("preferred_username", user)
                    .issueTime(new Date(Math.min(now, now + lifetimeS * 1000 - 60_000)))
                    .expirationTime(new Date(now + lifetimeS * 1000)).claim("scope", scope)
                    .claim("realm_access", Map.of("roles", roles));
            extra.forEach(c::claim);
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID())
                    .type(JOSEObjectType.JWT).build(), c.build());
            jwt.sign(new RSASSASigner(key));
            return jwt.serialize();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    String token(String user) {
        return token(user, "openid orders:read orders:write", List.of(), 300, Map.of());
    }

    String token(String user, List<String> roles) {
        return token(user, "openid orders:read orders:write", roles, 300, Map.of());
    }
}
