/*
 * Logback %msg converter that runs every formatted message through the Redactor.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.config;

import ch.qos.logback.classic.pattern.MessageConverter;
import ch.qos.logback.classic.spi.ILoggingEvent;

public class RedactingMessageConverter extends MessageConverter {

    @Override
    public String convert(ILoggingEvent event) {
        return Redactor.redact(super.convert(event));
    }
}
