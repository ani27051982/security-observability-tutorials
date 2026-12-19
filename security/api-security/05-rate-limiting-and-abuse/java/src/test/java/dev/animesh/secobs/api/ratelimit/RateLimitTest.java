// Bucket arithmetic, client IP behind proxies, and the endpoints with a movable clock.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.ratelimit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.function.DoubleSupplier;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class RateLimitTest {
    static final double[] T = {1000};

    @TestConfiguration
    static class Clock {
        @Bean
        @Primary
        DoubleSupplier testClock() {
            return () -> T[0];
        }
    }

    @Autowired
    MockMvc mvc;

    int login(String path, String user, String password, String xff) throws Exception {
        var req = post(path).contentType(MediaType.APPLICATION_JSON).content("{\"username\":\"" + user + "\",\"password\":\"" + password + "\"}");
        if (xff != null) {
            req.header("X-Forwarded-For", xff);
        }
        return mvc.perform(req).andReturn().getResponse().getStatus();
    }

    @Test
    void bucketArithmetic() {
        double[] t = {0};
        TokenBucket b = new TokenBucket(5, 1.0 / 12, () -> t[0]);
        for (int i = 0; i < 5; i++) {
            assertThat(b.take("k").allowed()).isTrue();
        }
        assertThat(b.take("k").retryAfter()).isEqualTo(12);
        t[0] += 11;
        assertThat(b.take("k").retryAfter()).isEqualTo(1);
        t[0] += 1;
        assertThat(b.take("k").allowed()).isTrue();
        t[0] += 3600;
        assertThat(b.take("k").remaining()).isEqualTo(4);
        assertThat(b.take("other").remaining()).isEqualTo(4);
        assertThatThrownBy(() -> new TokenBucket(0, 1, () -> 0)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void clientIp() {
        List<String> proxies = List.of("10.0.0.0/8");
        assertThat(ClientIp.leftmostXff("10.0.0.1", "6.6.6.6, 203.0.113.9")).isEqualTo("6.6.6.6");
        assertThat(ClientIp.leftmostXff("10.0.0.1", null)).isEqualTo("10.0.0.1");
        assertThat(ClientIp.trustedClientIp("10.0.0.1", "6.6.6.6, 203.0.113.9", proxies, 1)).isEqualTo("203.0.113.9");
        assertThat(ClientIp.trustedClientIp("10.0.0.1", "6.6.6.6, 203.0.113.9, 10.0.0.2", proxies, 2)).isEqualTo("203.0.113.9");
        assertThat(ClientIp.trustedClientIp("198.51.100.7", "6.6.6.6", proxies, 1)).isEqualTo("198.51.100.7");
        assertThat(ClientIp.trustedClientIp("10.0.0.1", " ", proxies, 1)).isEqualTo("10.0.0.1");
        assertThat(ClientIp.trustedClientIp("10.0.0.1", "10.0.0.3", proxies, 3)).isEqualTo("10.0.0.1");
        assertThat(ClientIp.inCidr("not-an-ip", "10.0.0.0/8")).isFalse();
        assertThat(ClientIp.inCidr("::1", "10.0.0.0/8")).isFalse();
    }

    @Test
    void rotatingXffDefeatsTheVulnerableLimitOnly() throws Exception {
        int vulnerable429 = 0;
        int fixed401 = 0;
        for (int i = 0; i < 100; i++) {
            vulnerable429 += login("/vulnerable/login", "alice", "guess", "198.51.100." + i) == 429 ? 1 : 0;
            fixed401 += login("/fixed/login", "alice", "guess", "198.51.100." + i) == 401 ? 1 : 0;
        }
        assertThat(vulnerable429).isZero();
        assertThat(fixed401).isEqualTo(5);
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.vulnerable_login_attempts").value(100))
                .andExpect(jsonPath("$.fixed_login_attempts").value(5));
    }

    @Test
    void sprayingAndTheHeaders() throws Exception {
        for (int i = 0; i < 5; i++) {
            assertThat(login("/fixed/login", "user" + i, "guess", null)).isEqualTo(401);
        }
        mvc.perform(post("/fixed/login").contentType(MediaType.APPLICATION_JSON).content("{\"username\":\"x\",\"password\":\"y\"}"))
                .andExpect(status().isTooManyRequests()).andExpect(header().string("Retry-After", "12"))
                .andExpect(header().string("RateLimit-Policy", "5;w=60"))
                .andExpect(header().string("RateLimit", "limit=5, remaining=0, reset=12"));
        T[0] += 12;
        assertThat(login("/fixed/login", "bob", "dev-only-not-a-secret-either", null)).isEqualTo(200);
        for (int i = 0; i < 6; i++) {
            login("/vulnerable/login", "alice", "guess", null);
        }
        assertThat(login("/vulnerable/login", "alice", "guess", null)).isEqualTo(429);
    }

    @Test
    void accountBucketAndPerUserApiLimit() throws Exception {
        for (int i = 0; i < 5; i++) {
            login("/fixed/login", "alice", "guess", "203.0.113." + i);
        }
        mvc.perform(post("/fixed/login").header("X-Forwarded-For", "203.0.113.99").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"alice\",\"password\":\"dev-only-not-a-secret\"}")).andExpect(status().isTooManyRequests())
                .andExpect(header().string("RateLimit-Policy", "5;w=900"));
        int ok = 0;
        for (int i = 0; i < 15; i++) {
            ok += mvc.perform(get("/fixed/orders").header("Authorization", "Bearer lab-token-alice")).andReturn().getResponse()
                    .getStatus() == 200 ? 1 : 0;
        }
        assertThat(ok).isEqualTo(10);
        mvc.perform(get("/fixed/orders").header("Authorization", "Bearer lab-token-bob"))
                .andExpect(header().string("RateLimit", "limit=10, remaining=9, reset=0"));
        mvc.perform(get("/fixed/orders").header("Authorization", "Bearer lab-token-alice")).andExpect(header().string("Retry-After", "1"));
        mvc.perform(get("/vulnerable/orders").header("Authorization", "Bearer lab-token-alice")).andExpect(status().isOk());
        mvc.perform(get("/fixed/orders")).andExpect(status().isUnauthorized());
        mvc.perform(get("/vulnerable/orders")).andExpect(status().isUnauthorized());
    }
}
