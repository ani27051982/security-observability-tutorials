/*
 * The status rule, the semconv lint, broken-tree detection and the default exporter wiring.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.concepts;

import static org.assertj.core.api.Assertions.assertThat;

import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.context.Scope;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.export.SpanExporter;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class RulesTest {
    @Test
    void httpStatusRule() {
        assertThat(HttpStatusRule.statusFor(SpanKind.SERVER, 404)).isEqualTo(StatusCode.UNSET);
        assertThat(HttpStatusRule.statusFor(SpanKind.SERVER, 503)).isEqualTo(StatusCode.ERROR);
        assertThat(HttpStatusRule.statusFor(SpanKind.CLIENT, 404)).isEqualTo(StatusCode.ERROR);
        assertThat(HttpStatusRule.statusFor(SpanKind.CLIENT, 302)).isEqualTo(StatusCode.UNSET);
    }

    @Test
    void lintFindsRenamedAndMisplacedAttributes() {
        assertThat(SemconvLint.lint(Set.of("http.method", "db.statement", "service.name", "ok"))).containsExactly(
                "db.statement is deprecated, use db.query.text",
                "http.method is deprecated, use http.request.method",
                "service.name belongs on the Resource, not on a span");
        assertThat(SemconvLint.lint(Set.of("http.method", "http.status_code", "http.url", "http.target", "http.scheme",
                "http.user_agent", "net.peer.name", "net.peer.port", "net.host.name", "db.system", "db.statement",
                "db.operation", "db.name", "deployment.environment"))).hasSize(14); // the same names as telemetry.py
    }

    @Test
    void brokenTreesAreReported() {
        InMemorySpanExporter exp = InMemorySpanExporter.create();
        // Read the spans before closing: shutting the provider down also clears the in-memory exporter.
        SdkTracerProvider provider = TelemetryConfig.provider(exp, "test", false);
        Tracer t = provider.get("t");
        Span a = t.spanBuilder("a").startSpan();
        try (Scope ignored = a.makeCurrent()) {
            t.spanBuilder("late child").startSpan().end(System.currentTimeMillis() * 1_000_000L + 5_000_000_000L,
                    java.util.concurrent.TimeUnit.NANOSECONDS);
        }
        a.end();
        t.spanBuilder("other").setNoParent().startSpan().end();
        var spans = exp.getFinishedSpanItems();
        provider.close();
        assertThat(SpanTree.problems(spans)).containsExactly("spans belong to more than one trace",
                "expected one root, found 2", "late child is not inside its parent a");
        assertThat(SpanTree.render(spans.subList(0, 1), List.of())).containsExactly("late child [INTERNAL] UNSET (orphan)");
    }

    @Test
    void defaultExporterIsANoopAndOtlpIsUsedWhenConfigured() {
        TelemetryConfig config = new TelemetryConfig();
        SpanExporter noop = config.spanExporter("");
        assertThat(noop.export(List.of()).isSuccess()).isTrue();
        SpanExporter otlp = config.spanExporter("http://127.0.0.1:1");
        assertThat(otlp.getClass().getSimpleName()).isEqualTo("OtlpHttpSpanExporter");
        otlp.shutdown();
        try (var sdk = config.openTelemetry(noop, "dev", true)) {
            assertThat(config.tracer(sdk)).isNotNull();
        }
        assertThat(SpanTree.key("x").getKey()).isEqualTo("x");
    }

    @Test
    void mainStartsAndStops() {
        var ctx = org.springframework.boot.SpringApplication.run(ShopApplication.class, "--server.port=0");
        assertThat(ctx.isRunning()).isTrue();
        ctx.close();
    }
}
