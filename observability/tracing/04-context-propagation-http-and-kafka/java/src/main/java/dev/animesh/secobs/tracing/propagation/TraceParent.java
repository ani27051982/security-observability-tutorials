/*
 * The traceparent header parsed by hand, rule by rule (version ff, length, lowercase hex, all-zero ids).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.propagation;

import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public record TraceParent(String version, String traceId, String spanId, int flags) {
    static final Pattern FORMAT = Pattern.compile("^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})(-.*)?$");

    public boolean sampled() {
        return (flags & 1) == 1;
    }

    public static Optional<TraceParent> parse(String value) {
        if (value == null) {
            return Optional.empty();
        }
        Matcher m = FORMAT.matcher(value);
        if (!m.matches()) {
            return Optional.empty();
        }
        String version = m.group(1);
        if (version.equals("ff") || (version.equals("00") && m.group(5) != null)) {
            return Optional.empty();
        }
        if (m.group(2).equals("0".repeat(32)) || m.group(3).equals("0".repeat(16))) {
            return Optional.empty();
        }
        return Optional.of(new TraceParent(version, m.group(2), m.group(3), Integer.parseInt(m.group(4), 16)));
    }
}
