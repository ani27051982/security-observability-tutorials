/*
 * The service against an issuer that this test controls: unknown key ids cannot force a fetch storm,
 * an issuer that is down is a 503 and not the client's fault; and what the exported spans carry.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import com.nimbusds.jose.jwk.JWKSet;
import com.sun.net.httpserver.HttpServer;
import io.opentelemetry.context.Context;
import io.opentelemetry.sdk.trace.ReadWriteSpan;
import io.opentelemetry.sdk.trace.ReadableSpan;
import io.opentelemetry.sdk.trace.SpanProcessor;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.micrometer.metrics.test.autoconfigure.AutoConfigureMetrics;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {"spring.test.tracing.export=true", "management.tracing.export.enabled=false"})
@AutoConfigureMockMvc
@AutoConfigureMetrics
@DirtiesContext
class IssuerAndSpansTest {

    static final AtomicInteger FETCHES = new AtomicInteger();
    static final List<ReadableSpan> SPANS = new CopyOnWriteArrayList<>();
    static final HttpServer CERTS = certs();
    static volatile boolean down;

    @TestConfiguration
    static class Collect {
        @Bean
        SpanProcessor collectSpans() {
            return new SpanProcessor() {
                @Override
                public void onStart(Context parent, ReadWriteSpan span) { }

                @Override
                public boolean isStartRequired() {
                    return false;
                }

                @Override
                public void onEnd(ReadableSpan span) {
                    SPANS.add(span);
                }

                @Override
                public boolean isEndRequired() {
                    return true;
                }
            };
        }
    }

    @Autowired
    MockMvc mvc;

    static HttpServer certs() {
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            byte[] jwks = new JWKSet(TestIssuer.INSTANCE.key.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
            server.createContext("/certs", ex -> {
                FETCHES.incrementAndGet();
                ex.sendResponseHeaders(down ? 503 : 200, down ? -1 : jwks.length);
                if (!down) {
                    ex.getResponseBody().write(jwks);
                }
                ex.close();
            });
            server.start();
            return server;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("orders.issuer", () -> TestIssuer.ISSUER);
        r.add("orders.audience", () -> TestIssuer.AUDIENCE);
        r.add("orders.jwks-uri", () -> "http://127.0.0.1:" + CERTS.getAddress().getPort() + "/certs");
    }

    @AfterAll
    static void stop() {
        CERTS.stop(0);
    }

    MockHttpServletResponse call(String path, String token, String ip) throws Exception {
        return mvc.perform(get(path).header("Authorization", "Bearer " + token).with(r -> {
            r.setRemoteAddr(ip);
            return r;
        })).andReturn().getResponse();
    }

    @Test
    void anIssuerThatIsDownIsOurErrorAndRandomKeyIdsCannotForceAFetchStorm() throws Exception {
        String token = TestIssuer.INSTANCE.token("alice");
        down = true;
        for (int i = 0; i < 12; i++) {
            MockHttpServletResponse r = call("/orders", token, "10.1.0.1");
            assertThat(r.getStatus()).isEqualTo(503);
            assertThat(OrdersApiTest.json(r).get("error").asString()).isEqualTo("service unavailable");
            assertThat(r.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
        }
        assertThat(FETCHES.get()).as("at most one try a second").isLessThan(6);
        String metrics = mvc.perform(get("/metrics")).andReturn().getResponse().getContentAsString();
        assertThat(metrics).containsPattern("orders_http_requests_total\\{.*status=\"503\".*} 12")
                .containsPattern("orders_security_events_total\\{event=\"auth.token_rejected\".*} 0")
                .doesNotContain("status=\"200\"");
        down = false;
        Thread.sleep(1100);
        assertThat(call("/orders", token, "10.1.0.1").getStatus()).isEqualTo(200);
        int before = FETCHES.get();
        for (int i = 0; i < 20; i++) {
            assertThat(call("/orders", OrdersApiTest.ownKey(token, "kid-" + i), "10.1.1." + i).getStatus()).isEqualTo(401);
        }
        assertThat(FETCHES.get()).as("keys fetched seconds ago are not fetched again").isEqualTo(before);
    }

    @Test
    void spansCarryNoPiiFromThePath() throws Exception {
        down = false;
        SPANS.clear();
        call("/orders/bob@example.com", TestIssuer.INSTANCE.token("alice"), "10.1.0.2");
        String attributes = SPANS.stream().map(s -> s.toSpanData().getAttributes().toString()).toList().toString();
        assertThat(attributes).contains("/orders/[EMAIL]").doesNotContain("bob@example.com");
    }
}
