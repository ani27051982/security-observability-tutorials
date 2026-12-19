/*
 * The one way to record a security event: a WARN line on the "security" logger with an event
 * field, an event on the current span, and a count in orders_security_events_total.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.tracing.Span;
import io.micrometer.tracing.Tracer;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.spi.LoggingEventBuilder;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

@Component
public class SecurityEvents {

    static final Logger SECURITY = LoggerFactory.getLogger("security");
    private final MeterRegistry registry;
    private final ObjectProvider<Tracer> tracer;

    public SecurityEvents(MeterRegistry registry, ObjectProvider<Tracer> tracer) {
        this.registry = registry;
        this.tracer = tracer;
    }

    public void record(String event, Object... keyValues) {
        Map<String, Object> fields = new LinkedHashMap<>();
        for (int i = 0; i + 1 < keyValues.length; i += 2) {
            fields.put(String.valueOf(keyValues[i]), keyValues[i + 1]);
        }
        LoggingEventBuilder line = SECURITY.atWarn().addKeyValue("event", event).addKeyValue("security", true);
        fields.forEach(line::addKeyValue);
        line.log("security event " + event);
        Tracer t = tracer.getIfAvailable();
        Span span = t == null ? null : t.currentSpan();
        if (span != null) {
            span.tag("security.event", event);
            span.event("security." + event);
        }
        registry.counter("orders.security.events", "event", event).increment();
    }
}
