/*
 * The SDK for the payments service: span limits (32 attributes, 16 events, 64 links) and an exporter that redacts and
 * then cuts values at 256 characters.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.manual;

import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.exporter.otlp.http.trace.OtlpHttpSpanExporter;
import io.opentelemetry.sdk.resources.Resource;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.SpanLimits;
import io.opentelemetry.sdk.trace.export.SimpleSpanProcessor;
import io.opentelemetry.sdk.trace.export.SpanExporter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class TelemetryConfig {
    static final SpanLimits LIMITS = SpanLimits.builder()
            .setMaxNumberOfAttributes(32).setMaxNumberOfEvents(16).setMaxNumberOfLinks(64).build();

    @Bean
    SpanExporter spanExporter(@Value("${tracing.otlp-endpoint:}") String endpoint) {
        return endpoint.isBlank() ? SpanExporter.composite()
                : OtlpHttpSpanExporter.builder().setEndpoint(endpoint + "/v1/traces").build();
    }

    @Bean(destroyMethod = "close")
    SdkTracerProvider tracerProvider(SpanExporter exporter, @Value("${payments.redact:true}") boolean redact) {
        return provider(redact ? new RedactingSpanExporter(exporter) : exporter);
    }

    static SdkTracerProvider provider(SpanExporter exporter) {
        return SdkTracerProvider.builder()
                .setResource(Resource.getDefault().merge(Resource.create(Attributes.builder()
                        .put("service.name", "payments-java").build())))
                .setSpanLimits(LIMITS)
                .addSpanProcessor(SimpleSpanProcessor.create(exporter))
                .build();
    }

    @Bean
    Tracer tracer(SdkTracerProvider provider) {
        return provider.get("dev.animesh.secobs.tracing.manual", "2.0.0");
    }
}
