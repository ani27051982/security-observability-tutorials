// Lesson 07 (Java) tests: scope and role authorities from Keycloak claims, @PreAuthorize combining them with
// a policy engine in the test JVM, and fail-closed when the policy engine is down.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.authz;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.JwtRequestPostProcessor;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class AuthzTest {
    static final HttpServer OPA;
    static final List<String> INPUTS = new CopyOnWriteArrayList<>();
    static volatile boolean opaDown;
    static volatile long opaDelayMs;

    static {
        try {
            OPA = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        } catch (IOException e) {
            throw new ExceptionInInitializerError(e);
        }
        // a stand-in that allows only dave (the real policy is tested with opa in the Python tests)
        OPA.createContext("/v1/data/orders/authz/decision", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            INPUTS.add(body);
            java.util.concurrent.locks.LockSupport.parkNanos(opaDelayMs * 1_000_000);
            byte[] out = ("{\"result\":{\"allow\":" + body.contains("\"sub\":\"dave\"") + ",\"reasons\":[]}}")
                    .getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(opaDown ? 500 : 200, out.length);
            try (OutputStream o = ex.getResponseBody()) {
                o.write(out);
            }
        });
        OPA.setExecutor(java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()); // a slow answer blocks no other
        OPA.start();
    }

    @DynamicPropertySource
    static void opa(DynamicPropertyRegistry r) {
        r.add("app.opa-url", () -> "http://127.0.0.1:" + OPA.getAddress().getPort());
        r.add("app.opa-timeout", () -> "1s");
    }

    @AfterAll
    static void stop() {
        OPA.stop(0);
    }

    @Autowired
    MockMvc mvc;

    static Jwt token(String user, String role, String scope) {
        return Jwt.withTokenValue("t").header("alg", "RS256").subject("id-" + user).claim("preferred_username", user)
                .claim("scope", scope).claim("realm_access", Map.of("roles", List.of(role)))
                .claim("region", List.of("eu")).audience(List.of("orders-api")).build();
    }

    static JwtRequestPostProcessor as(String user, String role, String scope) {
        return jwt().jwt(token(user, role, scope)).authorities(SecurityConfig::authorities);
    }

    @Test
    void scopesAndRolesBecomeAuthorities() {
        assertThat(SecurityConfig.authorities(token("bob", "support", "orders.read orders.refund")))
                .extracting(Object::toString).containsExactly("SCOPE_orders.read", "SCOPE_orders.refund", "ROLE_support");
        Jwt bare = Jwt.withTokenValue("t").header("alg", "RS256").subject("x").build();
        assertThat(SecurityConfig.authorities(bare)).isEmpty();
        assertThat(new SecurityConfig().jwtAuthenticationConverter().convert(token("bob", "support", "orders.read")).getName())
                .isEqualTo("bob");
        assertThat(SecurityConfig.audience("orders-api").validate(token("bob", "support", "x")).hasErrors()).isFalse();
        assertThat(SecurityConfig.audience("inventory-api").validate(token("bob", "support", "x")).hasErrors()).isTrue();
    }

    @Test
    void aSignedTokenWithAMissingClaimIsRefused() throws Exception {
        RSAKey key = new RSAKeyGenerator(2048).keyID("k1").generate();
        byte[] jwks = new JWKSet(key.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
        OPA.createContext("/jwks", ex -> {
            ex.sendResponseHeaders(200, jwks.length);
            try (OutputStream o = ex.getResponseBody()) {
                o.write(jwks);
            }
        });
        JwtDecoder decoder = new SecurityConfig().jwtDecoder("http://127.0.0.1:" + OPA.getAddress().getPort() + "/jwks",
                "https://idp.test", "orders-api");
        assertThat(decoder.decode(signed(key, null)).getSubject()).isEqualTo("id-dave");
        for (String claim : List.of("exp", "iat", "iss", "sub", "aud")) {
            String token = signed(key, claim);
            assertThatThrownBy(() -> decoder.decode(token)).as("without " + claim).isInstanceOf(BadJwtException.class);
        }
    }

    static String signed(RSAKey key, String missing) throws Exception {
        java.util.Date now = new java.util.Date();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k1").build(),
                new JWTClaimsSet.Builder().issuer("https://idp.test").audience("orders-api").subject("id-dave").issueTime(now)
                        .expirationTime(new java.util.Date(now.getTime() + 300_000)).claim(missing == null ? "x" : missing, null)
                        .build());
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }

    @Test
    void thePolicyDecidesAfterTheScopeCheck() throws Exception {
        INPUTS.clear();
        mvc.perform(post("/orders/2/refund").with(as("dave", "supervisor", "orders.read orders.refund")))
                .andExpect(status().isOk()).andExpect(jsonPath("$.by").value("dave"));
        assertThat(INPUTS.get(0)).contains("\"action\":\"refund\"", "\"region\":\"eu\"", "\"amount\":250", "\"roles\":[\"supervisor\"]");
        mvc.perform(get("/orders/1").with(as("bob", "support", "orders.read"))).andExpect(status().isForbidden());
        INPUTS.clear();
        mvc.perform(post("/orders/2/refund").with(as("dave", "supervisor", "orders.read"))).andExpect(status().isForbidden());
        assertThat(INPUTS).as("no scope, no policy call").isEmpty();
        mvc.perform(get("/orders/99").with(as("dave", "supervisor", "orders.read"))).andExpect(status().isForbidden());
    }

    @Test
    void aRoleOnlyRule() throws Exception {
        mvc.perform(get("/orders").with(as("bob", "support", "orders.read"))).andExpect(jsonPath("$.ids.length()").value(4));
        mvc.perform(get("/orders").with(as("alice", "customer", "orders.read"))).andExpect(status().isForbidden());
        mvc.perform(get("/orders")).andExpect(status().isUnauthorized());
        mvc.perform(get("/healthz")).andExpect(status().isOk());
    }

    @Test
    void thePolicyEngineDownMeansDeny() throws Exception {
        opaDown = true;
        try {
            mvc.perform(get("/orders/1").with(as("dave", "supervisor", "orders.read"))).andExpect(status().isForbidden());
        } finally {
            opaDown = false;
        }
        mvc.perform(get("/orders/1").with(as("dave", "supervisor", "orders.read"))).andExpect(status().isOk());
    }

    @Test
    void aPolicyEngineThatHangsMeansDenyTooAndSoon() throws Exception {
        opaDelayMs = 60_000; // far longer than app.opa-timeout
        long started = System.nanoTime();
        try {
            mvc.perform(get("/orders/1").with(as("dave", "supervisor", "orders.read"))).andExpect(status().isForbidden());
        } finally {
            opaDelayMs = 0;
        }
        assertThat(java.time.Duration.ofNanos(System.nanoTime() - started)).isLessThan(java.time.Duration.ofSeconds(30));
    }

    @Test
    void subjectUsesTheSubWhenThereIsNoUsername() {
        Jwt j = Jwt.withTokenValue("t").header("alg", "RS256").subject("svc").claim("region", "us").build();
        assertThat(OpaAuthorizer.subject(j)).containsEntry("sub", "svc").containsEntry("region", "us")
                .containsEntry("scopes", List.of()).containsEntry("roles", List.of());
    }

    @Test
    void mainStarts() {
        AuthzApplication.main(new String[] {"--server.port=0"});
    }
}
