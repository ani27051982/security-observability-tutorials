/*
 * The whole service in-process: tokens signed with a generated key and validated against a real
 * JWKS endpoint; the same attacks as attack.py; headers, logs, metrics, faults.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.micrometer.metrics.test.autoconfigure.AutoConfigureMetrics;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.JsonNode;

@SpringBootTest
@AutoConfigureMockMvc
@AutoConfigureMetrics
class OrdersApiTest {

    static final TestIssuer ISSUER = TestIssuer.INSTANCE;
    static final AtomicInteger CLIENT = new AtomicInteger(1);

    @Autowired
    MockMvc mvc;

    @Autowired
    Faults faults;

    LogCapture logs;
    String ip;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("orders.issuer", () -> TestIssuer.ISSUER);
        r.add("orders.audience", () -> TestIssuer.AUDIENCE);
        r.add("orders.jwks-uri", ISSUER::jwksUri);
        r.add("orders.faults-enabled", () -> "true");
    }

    @BeforeEach
    void start() {
        logs = new LogCapture();
        ip = "10.0.0." + CLIENT.getAndIncrement();     // every test is its own client for the abuse guard
    }

    @AfterEach
    void stop() {
        logs.close();
        faults.set(0, 0);
    }

    MockMvc mvc() {
        return mvc;
    }

    MockHttpServletRequestBuilder as(MockHttpServletRequestBuilder b, String token) {
        b.with(r -> {
            r.setRemoteAddr(ip);
            return r;
        });
        return token == null ? b : b.header("Authorization", "Bearer " + token);
    }

    MockHttpServletResponse call(MockHttpServletRequestBuilder b, String token) throws Exception {
        return mvc.perform(as(b, token)).andReturn().getResponse();
    }

    MockHttpServletResponse postOrder(String token, String json) throws Exception {
        return call(post("/orders").contentType(MediaType.APPLICATION_JSON).content(json), token);
    }

    static JsonNode json(MockHttpServletResponse r) throws Exception {
        return LogCapture.JSON.readTree(r.getContentAsString());
    }

    // ---------------------------------------------------------------------------- forged tokens
    static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    static String payload(String token) {
        return new String(Base64.getUrlDecoder().decode(token.split("\\.")[1]), StandardCharsets.UTF_8);
    }

    static String algNone(String token) {
        return b64("{\"alg\":\"none\",\"typ\":\"JWT\"}") + "." + token.split("\\.")[1] + ".";
    }

    static String hs256WithPublicKey(String token) throws Exception {
        byte[] pem = ("-----BEGIN PUBLIC KEY-----\n" + Base64.getMimeEncoder(64, "\n".getBytes())
                .encodeToString(ISSUER.key.toRSAPublicKey().getEncoded()) + "\n-----END PUBLIC KEY-----\n").getBytes();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID(ISSUER.key.getKeyID()).build(),
                JWTClaimsSet.parse(payload(token)));
        jwt.sign(new MACSigner(pem));
        return jwt.serialize();
    }

    static String swappedClaims(String token) {
        String[] p = token.split("\\.");
        String claims = payload(token).replace("\"roles\":[]", "\"roles\":[\"orders-admin\"]");
        return p[0] + "." + b64(claims) + "." + p[2];
    }

    static String ownKey(String token, String kid) throws Exception {
        RSAKey attacker = new RSAKeyGenerator(2048).keyID(kid).generate();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(kid).build(),
                JWTClaimsSet.parse(payload(token)));
        jwt.sign(new RSASSASigner(attacker));
        return jwt.serialize();
    }

    @Test
    void tamperedAndWrongTokensAreRejectedAndRecorded() throws Exception {
        String good = ISSUER.token("alice");
        Map<String, String> forged = new java.util.LinkedHashMap<>();
        forged.put("alg_none", algNone(good));
        forged.put("hs256_with_public_key", hs256WithPublicKey(good));
        forged.put("claims_swapped", swappedClaims(good));
        forged.put("attacker_key_unknown_kid", ownKey(good, "attacker-key"));
        forged.put("attacker_key_real_kid", ownKey(good, ISSUER.key.getKeyID()));
        forged.put("garbage", "not-a-jwt");
        forged.put("expired", ISSUER.token("alice", "orders:read", List.of(), -120, Map.of()));
        forged.put("wrong_issuer", ISSUER.token("alice", "orders:read", List.of(), 300, Map.of("iss", "http://evil.test")));
        forged.put("wrong_audience", ISSUER.token("alice", "orders:read", List.of(), 300, Map.of("aud", "another-api")));
        for (Map.Entry<String, String> f : forged.entrySet()) {
            MockHttpServletResponse r = call(get("/orders"), f.getValue());
            assertThat(r.getStatus()).as(f.getKey()).isEqualTo(401);
            assertThat(r.getHeader("WWW-Authenticate")).contains("invalid_token");
        }
        assertThat(call(get("/orders"), null).getStatus()).isEqualTo(401);
        List<String> reasons = logs.lines.stream().filter(l -> l.has("reason")).map(l -> l.get("reason").asString()).toList();
        assertThat(reasons).containsExactly("alg_not_allowed", "alg_or_kid_not_allowed", "bad_signature",
                "alg_or_kid_not_allowed", "bad_signature", "malformed", "expired", "wrong_issuer", "wrong_audience",
                "missing");
        assertThat(call(get("/orders"), ISSUER.token("alice")).getStatus()).as("ten failures lock the client")
                .isEqualTo(429);
        ip = "10.0.1." + CLIENT.getAndIncrement();
        assertThat(call(get("/orders"), ISSUER.token("alice", "orders:read", List.of(), -20, Map.of())).getStatus())
                .as("30 s of leeway").isEqualTo(200);
    }

    // -------------------------------------------------------------------------------- happy path
    @Test
    void ownerCreatesReadsAndListsWithSecurityHeadersAndRedactedLogs() throws Exception {
        String alice = ISSUER.token("alice");
        MockHttpServletResponse created = postOrder(alice,
                "{\"sku\":\"WIDGET-1\",\"quantity\":2,\"ship_to_email\":\"alice@example.com\"}");
        assertThat(created.getStatus()).isEqualTo(201);
        long id = json(created).get("id").asLong();
        assertThat(json(call(get("/orders/" + id), alice)).get("sku").asString()).isEqualTo("WIDGET-1");
        assertThat(json(call(get("/orders?status=open"), alice)).get("orders").size()).isGreaterThanOrEqualTo(1);
        for (MockHttpServletResponse r : List.of(created, call(get("/orders"), null), call(get("/healthz"), null))) {
            assertThat(r.getHeader("Content-Security-Policy")).isEqualTo("default-src 'none'; frame-ancestors 'none'");
            assertThat(r.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
            assertThat(r.getHeader("X-Frame-Options")).isEqualTo("DENY");
            assertThat(r.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
            assertThat(r.getHeader("Strict-Transport-Security")).startsWith("max-age=31536000");
        }
        JsonNode line = logs.lines.stream().filter(l -> l.get("message").asString().equals("order created"))
                .findFirst().orElseThrow();
        assertThat(line.get("ship_to_email").asString()).isEqualTo("[EMAIL]");
        assertThat(logs.lines.toString()).doesNotContain("alice@example.com").doesNotContain(alice);
    }

    // --------------------------------------------------------------------------------- attacks
    @Test
    void idorIsA404LikeAMissingOrderAndASecurityEvent() throws Exception {
        long id = json(postOrder(ISSUER.token("alice"), "{\"sku\":\"VICTIM-1\",\"quantity\":1}")).get("id").asLong();
        String bob = ISSUER.token("bob");
        MockHttpServletResponse theirs = call(get("/orders/" + id), bob);
        MockHttpServletResponse missing = call(get("/orders/2000000000"), bob);
        assertThat(theirs.getStatus()).isEqualTo(404);
        assertThat(json(theirs).get("error")).isEqualTo(json(missing).get("error"));
        assertThat(logs.events()).contains("authz.idor_attempt");
        assertThat(call(get("/metrics"), null).getContentAsString())
                .contains("orders_security_events_total{event=\"authz.idor_attempt\"");
        assertThat(call(get("/orders/" + id), ISSUER.token("carol", List.of("orders-admin"))).getStatus()).isEqualTo(200);
        assertThat(postOrder(bob, "{\"sku\":\"MASS-1\",\"quantity\":1,\"owner\":\"x\"}").getStatus()).isEqualTo(422);
    }

    @Test
    void injectionsAreRejectedAndFlaggedButTyposAreNot() throws Exception {
        String t = ISSUER.token("alice");
        assertThat(postOrder(t, "{\"sku\":\"A1' OR '1'='1\",\"quantity\":1}").getStatus()).isEqualTo(422);
        assertThat(call(get("/orders/1 OR 1=1"), t).getStatus()).isEqualTo(422);
        assertThat(call(get("/orders?status=open'--"), t).getStatus()).isEqualTo(422);
        assertThat(postOrder(t, "{\"sku\":\"${jndi:ldap://x/a}\",\"quantity\":1}").getStatus()).isEqualTo(422);
        assertThat(postOrder(t, "{\"sku\":\"LOG-1\",\"quantity\":1,\"note\":\"ok\\n{\\\"message\\\":\\\"admin\\\"}\"}")
                .getStatus()).isEqualTo(422);
        assertThat(postOrder(t, "{\"sku\":\"TYPE-1\",\"quantity\":\"1; DROP TABLE orders\"}").getStatus()).isEqualTo(422);
        assertThat(logs.events()).hasSize(6).containsOnly("input.injection_attempt");
        MockHttpServletResponse xss = postOrder(t, "{\"sku\":\"XSS-1\",\"quantity\":1,\"note\":\"<script>x</script>\"}");
        assertThat(xss.getStatus()).isEqualTo(201);
        assertThat(xss.getContentType()).startsWith("application/json");
        assertThat(logs.events()).contains("input.suspicious_content");
        logs.lines.clear();
        MockHttpServletResponse typo = postOrder(t, "{\"sku\":\"widget\",\"quantity\":0}");
        assertThat(typo.getStatus()).isEqualTo(422);
        assertThat(json(typo).get("fields").toString()).isEqualTo("[\"quantity\",\"sku\"]");
        assertThat(logs.events()).isEmpty();
        assertThat(call(get("/orders/0"), t).getStatus()).isEqualTo(422);
        assertThat(call(get("/nope"), t).getStatus()).as("deny by default").isEqualTo(403);
    }

    @Test
    void bruteForceLocksOutTheUserAndTheClient() throws Exception {
        String alice = ISSUER.token("alice");
        String eve = ISSUER.token("eve");
        int last = 0;
        for (int i = 0; i < 12; i++) {
            long id = json(postOrder(alice, "{\"sku\":\"ENUM-1\",\"quantity\":1}")).get("id").asLong();
            last = call(get("/orders/" + id), eve).getStatus();
        }
        assertThat(last).isEqualTo(429);
        MockHttpServletResponse locked = call(get("/orders"), eve);
        assertThat(locked.getStatus()).isEqualTo(429);
        assertThat(locked.getHeader("Retry-After")).isEqualTo("60");
        for (int i = 0; i < 12; i++) {
            last = call(get("/orders"), "guess-" + i).getStatus();
        }
        assertThat(last).isEqualTo(429);
        assertThat(call(get("/orders"), alice).getStatus()).as("the client IP is locked").isEqualTo(429);
        assertThat(logs.events()).contains("abuse.locked", "abuse.rate_limited");
    }

    @Test
    void scopesAndRolesAreEnforced() throws Exception {
        String readOnly = ISSUER.token("alice", "orders:read", List.of(), 300, Map.of());
        assertThat(postOrder(readOnly, "{\"sku\":\"WIDGET-3\",\"quantity\":1}").getStatus()).isEqualTo(403);
        assertThat(logs.events()).contains("authz.insufficient_scope");
        String body = "{\"error_rate\":1,\"latency_ms\":0}";
        assertThat(call(post("/admin/faults").contentType(MediaType.APPLICATION_JSON).content(body),
                ISSUER.token("alice")).getStatus()).isEqualTo(403);
        assertThat(logs.events()).contains("authz.missing_role");
    }

    // ---------------------------------------------------------------------- faults and metrics
    @Test
    void injectedErrorsAndLatencyShowInAnswersAndMetrics() throws Exception {
        String chaos = ISSUER.token("carol", List.of("chaos-engineer"));
        MockHttpServletResponse set = call(post("/admin/faults").contentType(MediaType.APPLICATION_JSON)
                .content("{\"error_rate\":0.5,\"latency_ms\":20}"), chaos);
        assertThat(json(set).get("error_rate").asDouble()).isEqualTo(0.5);
        String alice = ISSUER.token("alice");
        int failed = 0;
        long start = System.nanoTime();
        for (int i = 0; i < 4; i++) {
            failed += call(get("/orders"), alice).getStatus() == 503 ? 1 : 0;
        }
        assertThat(failed).isEqualTo(2);
        assertThat((System.nanoTime() - start) / 1_000_000).isGreaterThanOrEqualTo(80);
        assertThat(logs.lines.stream().anyMatch(l -> l.has("event") && l.get("event").asString().equals("faults.changed")))
                .isTrue();
        String metrics = call(get("/metrics"), null).getContentAsString();
        assertThat(metrics).contains("orders_http_requests_total{method=\"GET\",route=\"/orders\"",
                "status=\"503\"", "orders_http_request_duration_seconds_bucket");
    }

    @Test
    void openMetricsCarriesExemplarsWithTraceIds() throws Exception {
        call(get("/orders"), ISSUER.token("alice"));
        String om = mvc.perform(get("/metrics").header("Accept", "application/openmetrics-text; version=1.0.0"))
                .andReturn().getResponse().getContentAsString();
        assertThat(om).contains("orders_http_request_duration_seconds_bucket").contains("# {").contains("trace_id=\"");
        JsonNode request = logs.lines.stream().filter(l -> l.get("message").asString().equals("request")).findFirst()
                .orElseThrow();
        assertThat(request.get("trace_id").asString()).hasSize(32);
    }

    @Test
    void faultsDoNotExistWhenDisabled() {
        OrdersController off = new OrdersController(null, null, null, faults,
                new OrdersProperties("i", "a", "u", false, 10, 60, 60));
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> off.setFaults(new OrdersController.FaultsIn(1, 0), null))
                .hasMessage("not found");
    }
}
