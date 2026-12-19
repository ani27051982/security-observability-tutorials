/*
 * SDK with W3C trace context + baggage propagators, and the Kafka producer (MockProducer unless kafka.bootstrap is set).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.propagation;

import io.opentelemetry.api.baggage.propagation.W3CBaggagePropagator;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.api.trace.propagation.W3CTraceContextPropagator;
import io.opentelemetry.context.propagation.ContextPropagators;
import io.opentelemetry.context.propagation.TextMapPropagator;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.export.SimpleSpanProcessor;
import io.opentelemetry.sdk.trace.export.SpanExporter;
import java.util.Map;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.MockProducer;
import org.apache.kafka.clients.producer.Producer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class TelemetryConfig {
    static final TextMapPropagator PROPAGATOR = TextMapPropagator.composite(
            W3CTraceContextPropagator.getInstance(), W3CBaggagePropagator.getInstance());

    @Bean
    SpanExporter spanExporter() {
        return SpanExporter.composite();
    }

    @Bean(destroyMethod = "close")
    OpenTelemetrySdk openTelemetry(SpanExporter exporter) {
        return OpenTelemetrySdk.builder()
                .setTracerProvider(SdkTracerProvider.builder().addSpanProcessor(SimpleSpanProcessor.create(exporter)).build())
                .setPropagators(ContextPropagators.create(PROPAGATOR))
                .build();
    }

    @Bean
    Tracer tracer(OpenTelemetrySdk sdk) {
        return sdk.getTracer("dev.animesh.secobs.tracing.propagation");
    }

    @Bean(destroyMethod = "close")
    Producer<String, String> producer(@Value("${kafka.bootstrap:}") String bootstrap) {
        if (bootstrap.isBlank()) {
            return new MockProducer<>(true, null, new StringSerializer(), new StringSerializer());
        }
        return new KafkaProducer<>(Map.of("bootstrap.servers", bootstrap, "enable.idempotence", true),
                new StringSerializer(), new StringSerializer());
    }
}
