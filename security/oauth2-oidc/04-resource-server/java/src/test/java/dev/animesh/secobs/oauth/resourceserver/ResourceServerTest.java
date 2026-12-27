// Lesson 04 (Java) tests: the real NimbusJwtDecoder against a JWKS served in the test: good tokens,
// every rejection, RFC 6750 headers, alg none and HS256 confusion, and key rotation.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.resourceserver;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.nimbusds.jose.jwk.RSAKey;
import org.junit.jupiter.api.AfterAll;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

@SpringBootTest
@AutoConfigureMockMvc
class ResourceServerTest {
    static final TestIdp IDP;
    static final RSAKey K1 = TestIdp.newKey("k1");

    static {
        try {
            IDP = new TestIdp();
            IDP.published.add(K1);
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    @DynamicPropertySource
    static void issuer(DynamicPropertyRegistry r) {
        r.add("app.rs.issuer", () -> IDP.url);
        r.add("app.rs.jwks-url", () -> IDP.url + "/jwks");
    }

    @AfterAll
    static void stop() {
        IDP.close();
    }

    @Autowired
    MockMvc mvc;

    ResultActions read(String token) throws Exception {
        return mvc.perform(get("/orders").header("Authorization", "Bearer " + token));
    }

    String token(Map<String, Object> changes) {
        return TestIdp.sign(K1, IDP.claims(changes));
    }

    @Test
    void aGoodTokenReadsOrders() throws Exception {
        read(token(Map.of())).andExpect(status().isOk()).andExpect(jsonPath("$.caller").value("orders-reader"));
    }

    @Test
    void writeNeedsTheWriteScope() throws Exception {
        mvc.perform(post("/orders").header("Authorization", "Bearer " + token(Map.of()))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"item\":\"mouse\"}"))
                .andExpect(status().isForbidden())
                .andExpect(header().string("WWW-Authenticate", org.hamcrest.Matchers.containsString("insufficient_scope")));
        mvc.perform(post("/orders").header("Authorization", "Bearer " + token(Map.of("scope", "orders.read orders.write")))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"item\":\"mouse\"}"))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.owner").value("svc-1"));
    }

    @Test
    void noTokenGetsABareChallenge() throws Exception {
        // no error code without a token (RFC 6750 3.1); Spring Security 7 adds RFC 9728 resource metadata
        mvc.perform(get("/orders")).andExpect(status().isUnauthorized()).andExpect(header().string("WWW-Authenticate",
                "Bearer resource_metadata=\"http://localhost/.well-known/oauth-protected-resource\""));
        mvc.perform(get("/healthz")).andExpect(status().isOk());
    }

    @Test
    void claimsThatMakeASignedTokenUnacceptable() throws Exception {
        Instant now = Instant.now();
        List<Map<String, Object>> bad = List.of(
                Map.of("iss", "http://evil.test"),
                Map.of("aud", "inventory-api"),
                Map.of("iat", now.getEpochSecond() - 331, "exp", now.getEpochSecond() - 31),
                Map.of("nbf", now.getEpochSecond() + 60),
                Map.of("typ", "ID"));
        for (Map<String, Object> change : bad) {
            read(token(change)).andExpect(status().isUnauthorized())
                    .andExpect(header().string("WWW-Authenticate", org.hamcrest.Matchers.containsString("invalid_token")));
        }
        read(token(Map.of("iat", now.getEpochSecond() - 320, "exp", now.getEpochSecond() - 20))).andExpect(status().isOk()); // inside the 30 s skew
        Map<String, Object> listAud = new HashMap<>();
        listAud.put("aud", List.of("account", "orders-api"));
        read(token(listAud)).andExpect(status().isOk());
    }

    @Test
    void aSignedTokenWithAMissingClaimIsRefused() throws Exception {
        for (String claim : List.of("exp", "iat", "iss", "sub", "aud")) {
            Map<String, Object> without = new HashMap<>();
            without.put(claim, null);
            assertThat(read(token(without)).andReturn().getResponse().getStatus()).as("without " + claim).isEqualTo(401);
        }
    }

    @Test
    void anRfc9068AccessTokenIsAccepted() throws Exception {
        Map<String, Object> noTypClaim = new HashMap<>();
        noTypClaim.put("typ", null);
        read(TestIdp.sign(K1, IDP.claims(noTypClaim), "at+jwt")).andExpect(status().isOk());
        read(TestIdp.sign(K1, IDP.claims(noTypClaim), "JWT")).andExpect(status().isOk());
    }

    @Test
    void cachedKeysServeThroughAnOutage() throws Exception {
        try (TestIdp idp = new TestIdp()) {
            idp.published.add(K1);
            String token = TestIdp.sign(K1, idp.claims(Map.of()));
            idp.down = true;
            JwtDecoder cold = shortLived(idp);
            assertThatThrownBy(() -> cold.decode(token)).isInstanceOf(BadJwtException.class); // a 401; JwtException is a 500
            idp.down = false;
            JwtDecoder warm = shortLived(idp);
            warm.decode(token);
            idp.down = true;
            Thread.sleep(1_100); // the cache has expired
            assertThat(warm.decode(token).getSubject()).isEqualTo("svc-1");
            String unknown = TestIdp.sign(TestIdp.newKey("new"), idp.claims(Map.of()));
            assertThatThrownBy(() -> warm.decode(unknown)).isInstanceOf(BadJwtException.class);
        }
    }

    /** The decoder of the app with a cache of 1 s instead of 5 minutes. */
    static JwtDecoder shortLived(TestIdp idp) {
        return SecurityConfig.decoder(SecurityConfig.jwkSource(idp.url + "/jwks", Duration.ofSeconds(1), Duration.ofMillis(500)),
                idp.url, "orders-api", Duration.ofSeconds(30));
    }

    static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void algNoneAndHs256WithThePublicKeyAreRefused() throws Exception {
        String payload = b64(IDP.claims(Map.of("scope", "orders.write")).toString());
        read(b64("{\"alg\":\"none\",\"kid\":\"k1\"}") + "." + payload + ".").andExpect(status().isUnauthorized());
        String signingInput = b64("{\"alg\":\"HS256\",\"kid\":\"k1\"}") + "." + payload;
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(K1.toPublicJWK().toRSAPublicKey().getEncoded(), "HmacSHA256"));
        String sig = Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(signingInput.getBytes(StandardCharsets.UTF_8)));
        read(signingInput + "." + sig).andExpect(status().isUnauthorized());
        read(TestIdp.sign(TestIdp.newKey("k1"), IDP.claims(Map.of()))).andExpect(status().isUnauthorized()); // wrong key
    }

    @Test
    void unknownKidsAreRateLimitedAndANewKeyWaitsForTheNextAllowedRefetch() throws Exception {
        read(token(Map.of())).andExpect(status().isOk()); // the JWKS is cached now
        int hits = IDP.jwksHits.get();
        for (int i = 0; i < 20; i++) {
            read(TestIdp.sign(TestIdp.newKey("x" + i), IDP.claims(Map.of()))).andExpect(status().isUnauthorized());
        }
        assertThat(IDP.jwksHits.get() - hits).as("refetches caused by 20 unknown kids").isLessThanOrEqualTo(1);
        // the issuer publishes k2 and signs with it at once: inside the rate-limit window it is not seen yet
        RSAKey k2 = TestIdp.newKey("k2");
        IDP.published.add(k2);
        read(TestIdp.sign(k2, IDP.claims(Map.of()))).andExpect(status().isUnauthorized());
        // a decoder that has not fetched yet (a new pod) sees k2 on its first fetch
        JwtDecoder fresh = new SecurityConfig().jwtDecoder(IDP.url + "/jwks", IDP.url, "orders-api", Duration.ofSeconds(30));
        assertThat(fresh.decode(TestIdp.sign(k2, IDP.claims(Map.of()))).getSubject()).isEqualTo("svc-1");
        IDP.published.remove(k2);
    }

    @Test
    void springsDefaultJwkSetUriDecoderRefetchesForEveryUnknownKid() {
        JwtDecoder plain = NimbusJwtDecoder.withJwkSetUri(IDP.url + "/jwks").build();
        plain.decode(token(Map.of()));
        int hits = IDP.jwksHits.get();
        for (int i = 0; i < 20; i++) {
            String forged = TestIdp.sign(TestIdp.newKey("y" + i), IDP.claims(Map.of()));
            assertThatThrownBy(() -> plain.decode(forged)).isInstanceOf(JwtException.class);
        }
        assertThat(IDP.jwksHits.get() - hits).as("one JWKS download per forged token").isEqualTo(20);
    }

    @Test
    void mainStarts() {
        ResourceServerApplication.main(new String[] {"--server.port=0"});
    }
}
