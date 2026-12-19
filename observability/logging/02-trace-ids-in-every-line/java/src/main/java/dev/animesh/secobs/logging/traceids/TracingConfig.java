/*
 * The OpenTelemetry SDK, built by hand so every moving part is visible: a tracer provider for one service,
 * an exporter (OTLP/HTTP when otel.exporter.otlp.endpoint is set, or a SpanExporter bean such as the tests'
 * in-memory one), and the W3C trace-context propagator.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.traceids;

import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.api.trace.propagation.W3CTraceContextPropagator;
import io.opentelemetry.context.propagation.ContextPropagators;
import io.opentelemetry.exporter.otlp.http.trace.OtlpHttpSpanExporter;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.resources.Resource;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.SdkTracerProviderBuilder;
import io.opentelemetry.sdk.trace.export.SimpleSpanProcessor;
import io.opentelemetry.sdk.trace.export.SpanExporter;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
class TracingConfig {

    @Bean(destroyMethod = "close")
    OpenTelemetrySdk openTelemetry(@Value("${spring.application.name}") String service,
            @Value("${otel.exporter.otlp.endpoint:}") String endpoint, ObjectProvider<SpanExporter> exporters) {
        SdkTracerProviderBuilder tracing = SdkTracerProvider.builder()
                .setResource(Resource.create(Attributes.builder().put("service.name", service).build()));
        SpanExporter exporter = endpoint.isBlank() ? exporters.getIfAvailable()
                : OtlpHttpSpanExporter.builder().setEndpoint(endpoint + "/v1/traces").build();
        if (exporter != null) {
            // Simple (synchronous) export keeps the lesson deterministic; production uses a batch processor.
            tracing.addSpanProcessor(SimpleSpanProcessor.create(exporter));
        }
        return OpenTelemetrySdk.builder().setTracerProvider(tracing.build())
                .setPropagators(ContextPropagators.create(W3CTraceContextPropagator.getInstance())).build();
    }

    @Bean
    Tracer tracer(OpenTelemetry openTelemetry, @Value("${spring.application.name}") String service) {
        return openTelemetry.getTracer(service);
    }
}
