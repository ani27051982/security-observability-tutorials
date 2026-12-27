// Lesson 05 (Java) tests: a token endpoint and an orders API in the test JVM; one token for many calls,
// renewal 30 s before expiry on a clock the test moves, and a 401 that drops the cached token.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.clientcredentials;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = "spring.main.allow-bean-definition-overriding=true")
@AutoConfigureMockMvc
class ReportingJobTest {

    /** A clock the test moves forward. */
    static final class MovableClock extends Clock {
        volatile Instant now = Instant.now();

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

    static final MovableClock CLOCK = new MovableClock();
    static final HttpServer SERVER;
    static final AtomicInteger ISSUED = new AtomicInteger();
    static final List<String> AUTH = new CopyOnWriteArrayList<>();
    static final List<String> SEEN = new CopyOnWriteArrayList<>();
    static volatile int apiStatus = 200;
    static volatile int tokenStatus = 200;
    static volatile long delayMs = 0;
    static volatile String page;

    static {
        try {
            SERVER = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        } catch (IOException e) {
            throw new ExceptionInInitializerError(e);
        }
        SERVER.createContext("/token", ex -> {
            AUTH.add(ex.getRequestHeaders().getFirst("Authorization"));
            if (tokenStatus != 200) {
                send(ex, tokenStatus, "{}");
                return;
            }
            send(ex, 200, "{\"access_token\":\"t" + ISSUED.incrementAndGet()
                    + "\",\"token_type\":\"Bearer\",\"expires_in\":300,\"scope\":\"orders.read\"}");
        });
        SERVER.createContext("/orders", ex -> {
            SEEN.add(ex.getRequestHeaders().getFirst("Authorization"));
            if (delayMs > 0) {
                java.util.concurrent.locks.LockSupport.parkNanos(delayMs * 1_000_000);
            }
            if (apiStatus == 401) {
                apiStatus = 200;
                ex.getResponseHeaders().add("WWW-Authenticate", "Bearer error=\"invalid_token\"");
                send(ex, 401, "{}");
            } else if (apiStatus >= 500) {
                send(ex, apiStatus, "{}");
            } else if (page != null) {
                send(ex, 200, page);
            } else {
                send(ex, 200, "{\"orders\":[{\"id\":1},{\"id\":2}],\"caller\":\"reporting-job\"}");
            }
        });
        SERVER.setExecutor(java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()); // a slow answer blocks no other
        SERVER.start();
    }

    static void send(HttpExchange ex, int status, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(status, b.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(b);
        }
    }

    @DynamicPropertySource
    static void urls(DynamicPropertyRegistry r) {
        String base = "http://127.0.0.1:" + SERVER.getAddress().getPort();
        r.add("app.token-url", () -> base + "/token");
        r.add("app.orders-url", () -> base);
        r.add("app.client-secret", () -> "test-secret");
        r.add("app.timeout", () -> "1s");
    }

    @TestConfiguration
    static class TestClock {
        @Bean
        @Primary
        Clock clock() {
            return CLOCK;
        }
    }

    @AfterAll
    static void stop() {
        SERVER.stop(0);
    }

    @Autowired
    MockMvc mvc;

    @Autowired
    OAuth2AuthorizedClientService authorizedClients;

    @BeforeEach
    void reset() {
        authorizedClients.removeAuthorizedClient(ClientConfig.REGISTRATION, "anonymousUser");
        ISSUED.set(0);
        SEEN.clear();
        AUTH.clear();
        CLOCK.now = Instant.now();
        apiStatus = 200;
        tokenStatus = 200;
        delayMs = 0;
        page = null;
    }

    @Test
    void oneTokenServesManyCallsAndTheSecretTravelsInBasicAuth() throws Exception {
        for (int i = 0; i < 5; i++) {
            mvc.perform(get("/report")).andExpect(status().isOk()).andExpect(jsonPath("$.orders").value(2));
        }
        assertThat(ISSUED.get()).isEqualTo(1);
        assertThat(SEEN).containsOnly("Bearer t1").hasSize(5);
        assertThat(AUTH.get(0)).startsWith("Basic ");
    }

    @Test
    void theTokenIsRenewedThirtySecondsBeforeItExpires() throws Exception {
        mvc.perform(get("/report"));
        CLOCK.now = CLOCK.now.plus(Duration.ofSeconds(265));
        mvc.perform(get("/report"));
        assertThat(ISSUED.get()).isEqualTo(1);
        CLOCK.now = CLOCK.now.plus(Duration.ofSeconds(10)); // 275 s: inside the last 30 s
        mvc.perform(get("/report"));
        assertThat(ISSUED.get()).isEqualTo(2);
        assertThat(SEEN).containsExactly("Bearer t1", "Bearer t1", "Bearer t2");
    }

    @Test
    void a401DropsTheCachedTokenSoTheNextCallGetsANewOne() throws Exception {
        mvc.perform(get("/report")).andExpect(status().isOk());
        apiStatus = 401;
        mvc.perform(get("/report")).andExpect(status().isBadGateway()).andExpect(jsonPath("$.status").value(401));
        mvc.perform(get("/report")).andExpect(status().isOk());
        assertThat(SEEN).containsExactly("Bearer t1", "Bearer t1", "Bearer t2");
        mvc.perform(get("/healthz")).andExpect(status().isOk());
    }

    @Test
    void anOutageOfTheApiOrTheTokenEndpointIsA502() throws Exception {
        apiStatus = 503;
        mvc.perform(get("/report")).andExpect(status().isBadGateway()).andExpect(jsonPath("$.status").value(503));
        apiStatus = 200;
        delayMs = 60_000; // far longer than app.timeout: the job does not wait for an API that hangs
        long started = System.nanoTime();
        mvc.perform(get("/report")).andExpect(status().isBadGateway())
                .andExpect(jsonPath("$.error").value("orders API unreachable"));
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(30));
        delayMs = 0;
        page = "<html>maintenance</html>";
        mvc.perform(get("/report")).andExpect(status().isBadGateway())
                .andExpect(jsonPath("$.error").value("orders API gave no JSON answer"));
        page = null;
        authorizedClients.removeAuthorizedClient(ClientConfig.REGISTRATION, "anonymousUser");
        tokenStatus = 500;
        mvc.perform(get("/report")).andExpect(status().isBadGateway()).andExpect(jsonPath("$.error").value("no token"));
    }

    @Test
    void mainStarts() {
        ReportingJobApplication.main(new String[] {"--server.port=0"});
    }
}
