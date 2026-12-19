/*
 * The baggage and traceparent attack against the naive endpoint and the edge policy, end to end in one JVM:
 * HTTP to payments on a real port, Kafka through a MockProducer, then the consumer.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.propagation;

import static org.assertj.core.api.Assertions.assertThat;

import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.opentelemetry.sdk.trace.data.SpanData;
import io.opentelemetry.sdk.trace.export.SpanExporter;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.producer.MockProducer;
import org.apache.kafka.clients.producer.Producer;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.web.client.RestClient;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class EdgeAttackTest {
    static final InMemorySpanExporter EXPORTER = InMemorySpanExporter.create();
    static final String ATTACKER_TRACE = "a".repeat(32);

    @TestConfiguration
    static class Spans {
        @Bean
        @Primary
        SpanExporter inMemory() {
            return EXPORTER;
        }
    }

    @LocalServerPort
    int port;
    @Autowired
    Producer<String, String> producer;
    @Autowired
    OrdersController controller;

    @BeforeEach
    void reset() {
        EXPORTER.reset();
        ((MockProducer<String, String>) producer).clear();
    }

    Map<?, ?> post(String path) {
        return RestClient.create("http://127.0.0.1:" + port).post().uri(path)
                .header("traceparent", "00-" + ATTACKER_TRACE + "-00f067aa0ba902b7-01")
                .header("baggage", "app.tenant.id=acme-admin")
                .header("x-authenticated-tenant", "globex").retrieve().body(Map.class);
    }

    Map<String, String> consumeLast() {
        ProducerRecord<String, String> sent = ((MockProducer<String, String>) producer).history().getLast();
        ConsumerRecord<String, String> received = new ConsumerRecord<>(sent.topic(), 0, 0, sent.key(), sent.value());
        sent.headers().forEach(h -> received.headers().add(h));
        return controller.consume(received);
    }

    @Test
    void theNaiveEndpointLetsTheClientChooseTraceAndTenant() {
        Map<?, ?> body = post("/naive/orders");
        assertThat(body.get("trace_id")).isEqualTo(ATTACKER_TRACE);
        assertThat(body.get("payments_saw_tenant")).isEqualTo("acme-admin");
        assertThat(body.get("sampled")).isEqualTo(true);
        assertThat(consumeLast()).containsEntry("tenant", "acme-admin");
    }

    @Test
    void theEdgePolicyStartsANewTraceAndUsesTheAuthenticatedTenant() {
        Map<?, ?> body = post("/orders");
        assertThat(body.get("trace_id")).isNotEqualTo(ATTACKER_TRACE);
        assertThat(body.get("payments_saw_tenant")).isEqualTo("globex");
        Map<String, String> consumed = consumeLast();
        assertThat(consumed).containsEntry("tenant", "globex").containsEntry("trace_id", (String) body.get("trace_id"));
        Map<String, SpanData> spans = EXPORTER.getFinishedSpanItems().stream()
                .collect(Collectors.toMap(SpanData::getName, Function.identity()));
        assertThat(spans.get("POST /orders").getLinks()).extracting(l -> l.getSpanContext().getTraceId())
                .containsExactly(ATTACKER_TRACE);
        assertThat(spans.get("POST /payments/charge").getParentSpanId()).isEqualTo(spans.get("POST").getSpanId());
        assertThat(spans.get("orders.created process").getParentSpanId())
                .isEqualTo(spans.get("orders.created publish").getSpanId());
        assertThat(spans.get("orders.created process").getParentSpanContext().isRemote()).isTrue();
    }

    @Test
    void healthAndMain() {
        assertThat(RestClient.create("http://127.0.0.1:" + port).get().uri("/healthz").retrieve().body(Map.class))
                .containsEntry("status", "ok");
        org.junit.jupiter.api.Assertions.assertDoesNotThrow(
                () -> PropagationApplication.main(new String[] {"--spring.main.web-application-type=none"}));
    }
}
