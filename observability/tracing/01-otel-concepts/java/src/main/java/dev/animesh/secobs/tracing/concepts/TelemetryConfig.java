/*
 * Builds the OpenTelemetry SDK: a Resource that names the service, one span processor, one exporter.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.concepts;

import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.exporter.otlp.http.trace.OtlpHttpSpanExporter;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.resources.Resource;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.export.BatchSpanProcessor;
import io.opentelemetry.sdk.trace.export.SimpleSpanProcessor;
import io.opentelemetry.sdk.trace.export.SpanExporter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class TelemetryConfig {
    static final String SERVICE = "shop";
    static final String VERSION = "1.4.0";

    /** OTLP/HTTP when tracing.otlp-endpoint is set, otherwise spans go nowhere (tests replace this bean). */
    @Bean
    SpanExporter spanExporter(@Value("${tracing.otlp-endpoint:}") String endpoint) {
        if (endpoint.isBlank()) {
            return SpanExporter.composite();
        }
        return OtlpHttpSpanExporter.builder().setEndpoint(endpoint + "/v1/traces").build();
    }

    @Bean(destroyMethod = "close")
    OpenTelemetrySdk openTelemetry(SpanExporter exporter, @Value("${tracing.environment:dev}") String env,
                                   @Value("${tracing.batch:false}") boolean batch) {
        return OpenTelemetrySdk.builder().setTracerProvider(provider(exporter, env, batch)).build();
    }

    static SdkTracerProvider provider(SpanExporter exporter, String env, boolean batch) {
        Resource resource = Resource.getDefault().merge(Resource.create(Attributes.builder()
                .put("service.name", SERVICE)
                .put("service.version", VERSION)
                .put("deployment.environment.name", env)
                .build()));
        return SdkTracerProvider.builder()
                .setResource(resource)
                .addSpanProcessor(batch ? BatchSpanProcessor.builder(exporter).build() : SimpleSpanProcessor.create(exporter))
                .build();
    }

    @Bean
    Tracer tracer(OpenTelemetrySdk sdk) {
        return sdk.getTracer("dev.animesh.secobs.tracing.concepts", VERSION);
    }
}
