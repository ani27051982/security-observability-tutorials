/*
 * Registered with logging.structured.json.customizer: applies the Redactor to every value the structured
 * log formatter writes (message, key-value pairs, MDC, nested maps, the stack trace), keyed by the member name.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.redaction;

import ch.qos.logback.classic.spi.ILoggingEvent;

import org.springframework.boot.json.JsonWriter.Members;
import org.springframework.boot.json.JsonWriter.ValueProcessor;
import org.springframework.boot.logging.structured.StructuredLoggingJsonMembersCustomizer;

public class RedactingJsonCustomizer implements StructuredLoggingJsonMembersCustomizer<ILoggingEvent> {

    @Override
    public void customize(Members<ILoggingEvent> members) {
        members.applyingValueProcessor((ValueProcessor<Object>) (path, value) -> Redactor.redact(path.name(), value));
    }
}
