/*
 * The semantic-convention rule for HTTP span status: clients error on >= 400, servers only on >= 500.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.concepts;

import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;

public final class HttpStatusRule {
    private HttpStatusRule() {
    }

    public static StatusCode statusFor(SpanKind kind, int httpStatus) {
        if (httpStatus >= 500 || (kind == SpanKind.CLIENT && httpStatus >= 400)) {
            return StatusCode.ERROR;
        }
        return StatusCode.UNSET;
    }
}
