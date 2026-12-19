/*
 * A checkout whose payment call is sometimes slow: one span tree, one histogram sample (with an exemplar),
 * and log records emitted inside the spans so they carry the trace and span id.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.collector.correlation;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.logs.Logger;
import io.opentelemetry.api.logs.Severity;
import io.opentelemetry.api.metrics.DoubleHistogram;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.context.Scope;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import java.util.List;

public class Checkout {
    static final List<Double> BUCKETS = List.of(0.05, 0.1, 0.25, 0.5, 1.0, 2.5);
    static final Attributes ROUTE = Attributes.of(AttributeKey.stringKey("http.route"), "/checkout");

    private final Tracer tracer;
    private final DoubleHistogram duration;
    private final Logger log;

    public Checkout(OpenTelemetrySdk sdk) {
        this.tracer = sdk.getTracer("dev.animesh.secobs.collector.correlation");
        this.duration = sdk.getMeter("dev.animesh.secobs.collector.correlation").histogramBuilder("checkout.duration")
                .setUnit("s").setExplicitBucketBoundariesAdvice(BUCKETS).build();
        this.log = sdk.getLogsBridge().get("dev.animesh.secobs.collector.correlation");
    }

    private void emit(Severity severity, String body, Attributes attributes) {
        log.logRecordBuilder().setSeverity(severity).setSeverityText(severity.name()).setBody(body)
                .setAllAttributes(attributes).emit();
    }

    /** Returns the trace id. The customer id goes on the span and the logs, never on the metric. */
    public String handle(String customer, long paymentsDelayMs) throws InterruptedException {
        long start = System.nanoTime();
        Attributes who = Attributes.of(AttributeKey.stringKey("app.customer.id"), customer);
        Span root = tracer.spanBuilder("POST /checkout").setSpanKind(SpanKind.SERVER).setAllAttributes(ROUTE)
                .setAllAttributes(who).startSpan();
        try (Scope ignored = root.makeCurrent()) {
            emit(Severity.INFO, "checkout started", who);
            tracer.spanBuilder("inventory.reserve").startSpan().end();
            Span charge = tracer.spanBuilder("payments.charge").setSpanKind(SpanKind.CLIENT).startSpan();
            try (Scope ignoredCharge = charge.makeCurrent()) {
                Thread.sleep(paymentsDelayMs);
                if (paymentsDelayMs > 500) {
                    emit(Severity.WARN, "payments answered in " + paymentsDelayMs + " ms (retrying would double-charge)", who);
                }
            } finally {
                charge.end();
            }
            double seconds = (System.nanoTime() - start) / 1e9;
            duration.record(seconds, ROUTE);  // inside the span: the exemplar gets this trace id
            emit(Severity.INFO, "checkout finished", Attributes.empty());
            return root.getSpanContext().getTraceId();
        } finally {
            root.end();
        }
    }
}
