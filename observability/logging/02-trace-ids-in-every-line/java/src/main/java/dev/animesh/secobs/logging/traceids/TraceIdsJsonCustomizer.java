/*
 * Adds trace_id, span_id and trace_sampled to every structured log line, read from the span that is current
 * on the logging thread at the moment the line is written (the same idea as the Python structlog processor).
 * Registered with logging.structured.json.customizer. Lines outside a span get none of the three fields.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.traceids;

import ch.qos.logback.classic.spi.ILoggingEvent;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanContext;

import org.springframework.boot.json.JsonWriter.Members;
import org.springframework.boot.logging.structured.StructuredLoggingJsonMembersCustomizer;

public class TraceIdsJsonCustomizer implements StructuredLoggingJsonMembersCustomizer<ILoggingEvent> {

    @Override
    public void customize(Members<ILoggingEvent> members) {
        members.add("trace_id", () -> valid().map(SpanContext::getTraceId).orElse(null)).whenNotNull();
        members.add("span_id", () -> valid().map(SpanContext::getSpanId).orElse(null)).whenNotNull();
        members.add("trace_sampled", () -> valid().map(SpanContext::isSampled).orElse(null)).whenNotNull();
    }

    static java.util.Optional<SpanContext> valid() {
        SpanContext ctx = Span.current().getSpanContext();
        return ctx.isValid() ? java.util.Optional.of(ctx) : java.util.Optional.empty();
    }
}
