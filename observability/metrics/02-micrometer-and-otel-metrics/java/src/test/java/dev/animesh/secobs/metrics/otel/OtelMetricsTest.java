/*
 * One Micrometer meter, two wire formats: Prometheus text names it orders_placed_total, OTLP carries the dotted
 * name orders.placed and lets the receiver (Prometheus) translate it.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.otel;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import com.sun.net.httpserver.HttpServer;

import io.micrometer.core.instrument.Clock;
import io.micrometer.core.instrument.Counter;
import io.micrometer.registry.otlp.OtlpConfig;
import io.micrometer.registry.otlp.OtlpMeterRegistry;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.micrometer.metrics.test.autoconfigure.AutoConfigureMetrics;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@AutoConfigureMetrics
class OtelMetricsTest {

    @Autowired
    MockMvc mvc;

    @Test
    void prometheusTextUsesMicrometersNamingConvention() throws Exception {
        mvc.perform(post("/checkout").param("items", "10").content("x".repeat(100))).andExpect(status().isOk());
        String text = mvc.perform(get("/actuator/prometheus")).andReturn().getResponse().getContentAsString();
        assertThat(text)
                .contains("orders_placed_total{payment_method=\"card\"} 1.0")
                .contains("network_io_bytes_total 300.0")
                .contains("queue_utilization 0.1") // Micrometer adds no _ratio; the OTLP translation does
                .contains("orders_in_flight 0.0")
                .contains("http_server_requests_seconds_count{"); // not OTel's http_server_request_duration_seconds
    }

    @Test
    void otlpRegistryPushesDottedNamesAsProtobuf() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var bodies = new CopyOnWriteArrayList<String>();
        var types = new CopyOnWriteArrayList<String>();
        server.createContext("/v1/metrics", exchange -> {
            types.add(exchange.getRequestHeaders().getFirst("Content-Type"));
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.ISO_8859_1));
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/v1/metrics";
        Map<String, String> props = Map.of("otlp.url", url, "otlp.step", "1s",
                "otlp.resourceAttributes", "service.name=checkout-java");
        OtlpConfig config = props::get;
        OtlpMeterRegistry registry = new OtlpMeterRegistry(config, Clock.SYSTEM);
        Counter.builder("orders.placed").tag("payment.method", "card").register(registry).increment(3);
        registry.close(); // publishes once more on close
        server.stop(0);
        assertThat(types).contains("application/x-protobuf");
        String wire = String.join("", bodies);
        assertThat(wire).contains("orders.placed").contains("payment.method").contains("checkout-java")
                .doesNotContain("orders_placed_total");
        assertThat(config.step()).isEqualTo(Duration.ofSeconds(1));
    }

    @Test
    void mainStarts() {
        OtelMetricsApplication.main(new String[] {"--spring.main.web-application-type=none"});
    }
}
