/*
 * Logback %ex converter: exception messages carry secrets as often as log messages do.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.config;

import ch.qos.logback.classic.pattern.ExtendedThrowableProxyConverter;
import ch.qos.logback.classic.spi.IThrowableProxy;

public class RedactingThrowableConverter extends ExtendedThrowableProxyConverter {

    @Override
    protected String throwableProxyToString(IThrowableProxy tp) {
        return Redactor.redact(super.throwableProxyToString(tp));
    }
}
