/*
 * Redaction rules, exporter plumbing and span limits.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.manual;

import static org.assertj.core.api.Assertions.assertThat;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import java.util.List;
import org.junit.jupiter.api.Test;

class RedactionTest {
    @Test
    void rules() {
        assertThat(Redaction.redact("app.order.id", "4111111111111112").value()).isEqualTo("4111111111111112");
        assertThat(Redaction.redact("app.note", "card 4111 1111 1111 1111 ok"))
                .isEqualTo(new Redaction.Result("card [REDACTED:card_number] ok", List.of("card_number")));
        assertThat(Redaction.redact("http.request.header.authorization", "Bearer x").value()).isEqualTo("[REDACTED:key]");
        assertThat(Redaction.redact("t", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln").hits()).containsExactly("jwt");
        assertThat(Redaction.redact("t", "AKIAIOSFODNN7EXAMPLE").hits()).containsExactly("aws_key_id");
        assertThat(Redaction.luhn("4111111111111111")).isTrue();
    }

    @Test
    void exporterRedactsAndCountsAndDelegates() {
        InMemorySpanExporter inner = InMemorySpanExporter.create();
        RedactingSpanExporter redactor = new RedactingSpanExporter(inner);
        SdkTracerProvider provider = TelemetryConfig.provider(redactor);
        Span s = provider.get("t").spanBuilder("x").setAttribute("cvv", 123L).setAttribute("n", 7L)
                .setAttribute("app.note", "mail ana@shop.example").startSpan();
        s.end();
        var exported = inner.getFinishedSpanItems().get(0).getAttributes();
        assertThat(exported.get(AttributeKey.stringKey("cvv"))).isEqualTo("[REDACTED:key]");
        assertThat(exported.get(AttributeKey.longKey("n"))).isEqualTo(7L);
        assertThat(redactor.hits()).containsEntry("key", 1).containsEntry("email", 1);
        assertThat(redactor.flush().isSuccess()).isTrue();
        provider.close();
        TelemetryConfig config = new TelemetryConfig();
        assertThat(config.spanExporter("http://127.0.0.1:1").getClass().getSimpleName()).isEqualTo("OtlpHttpSpanExporter");
        try (SdkTracerProvider p = config.tracerProvider(config.spanExporter(""), false)) {
            assertThat(config.tracer(p)).isNotNull();
        }
    }

    @Test
    void limitsTruncateAndDrop() {
        InMemorySpanExporter exp = InMemorySpanExporter.create();
        SdkTracerProvider provider = TelemetryConfig.provider(exp);
        Span s = provider.get("t").spanBuilder("big").setAttribute("app.request.body", "x".repeat(10_000)).startSpan();
        for (int i = 0; i < 40; i++) {
            s.setAttribute("app.extra." + i, (long) i);
        }
        s.end();
        var data = exp.getFinishedSpanItems().get(0);
        assertThat(data.getAttributes().get(AttributeKey.stringKey("app.request.body"))).hasSize(256);
        assertThat(data.getAttributes().size()).isEqualTo(32);
        assertThat(data.getTotalAttributeCount()).isEqualTo(41);
        assertThat(PaymentsController.brand("3")).isEqualTo("other");
    }
}
