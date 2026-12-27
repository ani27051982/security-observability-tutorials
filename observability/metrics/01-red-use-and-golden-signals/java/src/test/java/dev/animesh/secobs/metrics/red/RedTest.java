/*
 * The Java app exposes the same metric contract as the Python one (read from its golden file), and the pool's
 * USE gauges move under contention.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.red;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.CountDownLatch;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.micrometer.metrics.test.autoconfigure.AutoConfigureMetrics;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest(properties = {"work.ms=1", "pool.size=1", "pool.timeout-ms=50"})
@AutoConfigureMockMvc
@AutoConfigureMetrics
class RedTest {

    @Autowired
    MockMvc mvc;

    @Autowired
    ConnectionPool pool;

    String scrape() throws Exception {
        return mvc.perform(get("/actuator/prometheus")).andReturn().getResponse().getContentAsString();
    }

    @Test
    void sameMetricContractAsThePythonApp() throws Exception {
        mvc.perform(get("/orders/o-1")).andExpect(status().isOk());
        mvc.perform(post("/orders/o-1/pay").param("fail", "true")).andExpect(status().isInternalServerError());
        String text = scrape();
        JsonNode contract = JsonMapper.builder().build()
                .readTree(Path.of("../tests/regression/golden/metric_contract.json").toFile());
        for (Map.Entry<String, JsonNode> family : contract.properties()) {
            String type = family.getValue().path("type").asString();
            String typeLine = family.getKey() + ("counter".equals(type) ? "_total" : ""); // text format 0.0.4 names
            assertThat(text).as(family.getKey()).contains("# TYPE " + typeLine + " " + type);
            for (JsonNode sample : family.getValue().path("samples")) {
                assertThat(text).as(sample.asString()).containsPattern("(?m)^" + sample.asString() + "[{ ]");
            }
            for (JsonNode label : family.getValue().path("labels")) {
                assertThat(text).as(family.getKey() + " " + label).containsPattern(family.getKey() + "\\w*\\{[^}]*" + label.asString() + "=");
            }
        }
        assertThat(text).contains("uri=\"/orders/{orderId}\"").contains("outcome=\"SERVER_ERROR\"")
                .contains("http_server_requests_seconds_bucket{").contains("le=\"0.25\"");
    }

    @Test
    void exhaustedPoolAnswers503AndCountsTheTimeout() throws Exception {
        pool.slots().acquire();
        try {
            mvc.perform(get("/orders/o-2")).andExpect(status().isServiceUnavailable());
        } finally {
            pool.slots().release();
        }
        assertThat(scrape()).containsPattern("(?m)^db_pool_connections_timeout_total 1\\.0");
        mvc.perform(get("/orders")).andExpect(status().isOk());
        mvc.perform(post("/orders/o-1/pay")).andExpect(status().isOk());
    }

    @Test
    void aCrashIsCountedAsA500AndFreesThePool() throws Exception {
        for (int i = 0; i < 2; i++) { // MockMvc rethrows what Tomcat turns into a 500
            assertThatThrownBy(() -> mvc.perform(post("/orders/o-1/pay").param("crash", "true")))
                    .hasRootCauseInstanceOf(IllegalStateException.class);
        }
        String crashes = scrape().lines().filter(l -> l.startsWith("http_server_requests_seconds_count{"))
                .filter(l -> l.contains("exception=\"IllegalStateException\"")).findFirst().orElseThrow();
        assertThat(crashes).contains("method=\"POST\"", "outcome=\"SERVER_ERROR\"", "status=\"500\"",
                "uri=\"/orders/{orderId}/pay\"").endsWith(" 2");
        assertThatThrownBy(() -> pool.withConnection(() -> {
            throw new IllegalStateException("query failed");
        })).isInstanceOf(IllegalStateException.class);
        assertThat(pool.active.get()).isZero();
        assertThat(pool.slots().availablePermits()).isEqualTo(1);
    }

    @Test
    void useGaugesUnderContention() throws Exception {
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        ConnectionPool p = new ConnectionPool(registry, 1, 2_000);
        CountDownLatch holding = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Thread holder = new Thread(() -> {
            try {
                p.withConnection(() -> {
                    holding.countDown();
                    try {
                        release.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                });
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        holder.start();
        holding.await();
        Thread waiter = new Thread(() -> {
            try {
                p.withConnection(() -> { });
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        waiter.start();
        Thread.sleep(100);
        assertThat(registry.get("db.pool.connections.active").gauge().value()).isEqualTo(1.0);
        assertThat(registry.get("db.pool.connections.pending").gauge().value()).isEqualTo(1.0);
        assertThat(registry.get("db.pool.connections.max").gauge().value()).isEqualTo(1.0);
        release.countDown();
        holder.join();
        waiter.join();
        assertThat(registry.get("db.pool.connections.pending").gauge().value()).isZero();
        ConnectionPool tiny = new ConnectionPool(new SimpleMeterRegistry(), 1, 1);
        tiny.slots().acquire();
        assertThatThrownBy(() -> tiny.withConnection(() -> { })).isInstanceOf(ConnectionPool.PoolTimeoutException.class);
        OrdersController.sleep(1);
    }

    @Test
    void mainStarts() {
        RedApplication.main(new String[] {"--spring.main.web-application-type=none"});
    }
}
