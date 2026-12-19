/*
 * The same propagation through a real broker: apache/kafka 4.4.0 in Testcontainers, a real producer and consumer.
 * Skipped when Docker is not available; CI has Docker.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.propagation;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.web.client.RestClient;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.kafka.KafkaContainer;

@Testcontainers(disabledWithoutDocker = true)
class KafkaContainerTest {
    @Container
    static final KafkaContainer KAFKA = new KafkaContainer("apache/kafka:4.4.0");

    @Test
    void contextCrossesARealBroker() {
        SpringApplication app = new SpringApplication(PropagationApplication.class);
        app.setWebApplicationType(WebApplicationType.SERVLET);
        try (ConfigurableApplicationContext ctx = app.run("--server.port=0", "--kafka.bootstrap=" + KAFKA.getBootstrapServers())) {
            int port = Integer.parseInt(ctx.getEnvironment().getProperty("local.server.port"));
            Map<?, ?> body = RestClient.create("http://127.0.0.1:" + port).post().uri("/orders")
                    .header("x-authenticated-tenant", "globex").retrieve().body(Map.class);
            try (KafkaConsumer<String, String> consumer = new KafkaConsumer<>(Map.of(
                    "bootstrap.servers", KAFKA.getBootstrapServers(), "group.id", "t-" + UUID.randomUUID(),
                    "auto.offset.reset", "earliest"), new StringDeserializer(), new StringDeserializer())) {
                consumer.subscribe(List.of(OrdersController.TOPIC));
                ConsumerRecord<String, String> record = null;
                long deadline = System.nanoTime() + Duration.ofSeconds(60).toNanos();
                while (record == null && System.nanoTime() < deadline) {
                    for (ConsumerRecord<String, String> r : consumer.poll(Duration.ofMillis(500))) {
                        record = r;
                    }
                }
                assertThat(record).isNotNull();
                Map<String, String> consumed = ctx.getBean(OrdersController.class).consume(record);
                assertThat(consumed).containsEntry("trace_id", (String) body.get("trace_id")).containsEntry("tenant", "globex");
            }
        }
    }
}
