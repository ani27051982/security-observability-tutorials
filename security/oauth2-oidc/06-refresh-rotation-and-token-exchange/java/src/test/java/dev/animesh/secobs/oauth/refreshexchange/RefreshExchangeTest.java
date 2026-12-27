// Lesson 06 (Java) tests: rotation, reuse revokes the family, lifetimes, exchange rules, and the endpoint.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.refreshexchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

@SpringBootTest
@AutoConfigureMockMvc
class RefreshExchangeTest {
    @Autowired
    MockMvc mvc;

    @Autowired
    TokenService sts;

    static final class MovableClock extends Clock {
        Instant now = Instant.parse("2026-01-01T00:00:00Z");

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    @Test
    void reuseRevokesTheWholeFamily() {
        RefreshTokenStore s = new RefreshTokenStore(Clock.systemUTC(), Duration.ofMinutes(30), Duration.ofHours(10));
        String t1 = s.issue("alice", "spa", "orders.read");
        String t2 = s.rotate(t1, "spa").getKey();
        assertThat(t2).isNotEqualTo(t1);
        assertThat(s.storesOnlyHashes(t1)).isTrue();
        assertThatThrownBy(() -> s.rotate(t1, "spa")).isInstanceOf(RefreshTokenStore.ReuseDetected.class);
        assertThatThrownBy(() -> s.rotate(t2, "spa")).hasMessage("refresh token revoked");
        assertThatThrownBy(() -> s.rotate("nope", "spa")).hasMessage("unknown refresh token");
        String other = s.issue("alice", "spa", "s");
        assertThatThrownBy(() -> s.rotate(other, "evil")).hasMessage("refresh token was issued to another client");
    }

    @Test
    void idleAndAbsoluteLifetimes() {
        MovableClock c = new MovableClock();
        RefreshTokenStore s = new RefreshTokenStore(c, Duration.ofMinutes(30), Duration.ofMinutes(60));
        String t = s.issue("alice", "spa", "s");
        c.now = c.now.plus(Duration.ofMinutes(31));
        assertThatThrownBy(() -> s.rotate(t, "spa")).hasMessage("refresh token expired (idle)");
        String u = s.issue("alice", "spa", "s");
        for (int i = 0; i < 3; i++) {
            c.now = c.now.plus(Duration.ofMinutes(20));
            u = s.rotate(u, "spa").getKey();
        }
        c.now = c.now.plus(Duration.ofMinutes(20));
        String last = u;
        assertThatThrownBy(() -> s.rotate(last, "spa")).hasMessageContaining("absolute");
    }

    static final Map<String, Object> SUBJECT = Map.of("iss", "http://idp", "sub", "alice", "aud", List.of("orders-api"),
            "exp", 2_000_000L);

    @Test
    void exchangeNarrowsAndRecordsTheActor() {
        Map<String, Object> out = ExchangePolicy.lessonDefaults().exchange(SUBJECT, "orders-api", "inventory-api", "inventory.read", 1_999_900L);
        assertThat(out).containsEntry("aud", "inventory-api").containsEntry("azp", "orders-api")
                .containsEntry("act", Map.of("sub", "orders-api")).containsEntry("exp", 2_000_000L);
        Map<String, Object> chained = new java.util.HashMap<>(SUBJECT);
        chained.put("act", Map.of("sub", "gateway"));
        chained.put("aud", "orders-api");
        assertThat(ExchangePolicy.lessonDefaults().exchange(chained, "orders-api", "inventory-api", null, 1_000_000L))
                .containsEntry("act", Map.of("sub", "orders-api", "act", Map.of("sub", "gateway")))
                .containsEntry("exp", 1_000_300L).containsEntry("scope", "inventory.read");
    }

    @Test
    void exchangeRefusals() {
        ExchangePolicy p = ExchangePolicy.lessonDefaults();
        assertThatThrownBy(() -> p.exchange(SUBJECT, "reporting-job", "inventory-api", null, 0))
                .hasMessage("subject token was not issued to the requester");
        assertThatThrownBy(() -> p.exchange(SUBJECT, "orders-api", "payments-api", null, 0))
                .isInstanceOfSatisfying(ExchangePolicy.ExchangeError.class, e -> assertThat(e.error()).isEqualTo("invalid_target"));
        assertThatThrownBy(() -> p.exchange(SUBJECT, "orders-api", "inventory-api", "inventory.write", 0))
                .hasMessageContaining("scopes not available");
        Map<String, Object> mayAct = new java.util.HashMap<>(SUBJECT);
        mayAct.put("may_act", Map.of("sub", "gateway"));
        assertThatThrownBy(() -> p.exchange(mayAct, "orders-api", "inventory-api", null, 0))
                .hasMessage("the subject token does not allow this actor");
    }

    ResultActions form(String body, String auth) throws Exception {
        var req = post("/token").contentType(MediaType.APPLICATION_FORM_URLENCODED).content(body);
        if (auth != null) {
            req.header("Authorization", "Basic " + Base64.getEncoder().encodeToString(auth.getBytes(StandardCharsets.UTF_8)));
        }
        return mvc.perform(req);
    }

    @Test
    void endpointRotatesAndDetectsReuse() throws Exception {
        String rt = sts.login("alice", "orders-spa", "orders.read").get("refresh_token");
        form("grant_type=refresh_token&client_id=orders-spa&refresh_token=" + rt, null).andExpect(status().isOk());
        form("grant_type=refresh_token&client_id=orders-spa&refresh_token=" + rt, null)
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_grant"));
        form("grant_type=password", null).andExpect(jsonPath("$.error").value("unsupported_grant_type"));
        mvc.perform(get("/healthz")).andExpect(status().isOk());
    }

    @Test
    void endpointExchanges() throws Exception {
        String subject = sts.login("alice", "orders-spa", "orders.read").get("access_token");
        String base = "grant_type=" + TokenService.TOKEN_EXCHANGE + "&subject_token_type=" + TokenService.ACCESS_TOKEN_TYPE
                + "&audience=inventory-api&subject_token=";
        String body = form(base + subject, "orders-api:demo-orders-secret").andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        SignedJWT issued = SignedJWT.parse(JsonPath.read(body, "$.access_token"));
        assertThat(issued.getJWTClaimsSet().getAudience()).containsExactly("inventory-api");
        assertThat(issued.getJWTClaimsSet().getClaim("act")).isEqualTo(Map.of("sub", "orders-api"));
        form(base + subject, null).andExpect(status().isUnauthorized());
        form(base + subject, "orders-api:wrong").andExpect(status().isUnauthorized());
        form(base + subject, "reporting-job:demo-job-secret").andExpect(jsonPath("$.error").value("invalid_request"));
        form(base + "garbage", "orders-api:demo-orders-secret").andExpect(jsonPath("$.error").value("invalid_request"));
        for (String auth : new String[] {"Basic ###", "Basic ", "Bearer x"}) {
            mvc.perform(post("/token").contentType(MediaType.APPLICATION_FORM_URLENCODED).content(base + subject)
                    .header("Authorization", auth)).andExpect(status().isUnauthorized());
        }
        form(base.replace(TokenService.ACCESS_TOKEN_TYPE, "x") + subject, "orders-api:demo-orders-secret")
                .andExpect(jsonPath("$.error").value("invalid_request"));
    }

    @Test
    void mainStarts() {
        RefreshExchangeApplication.main(new String[] {"--server.port=0"});
    }
}
