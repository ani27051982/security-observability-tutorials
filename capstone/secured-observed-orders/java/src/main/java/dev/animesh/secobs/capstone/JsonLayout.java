/*
 * Logback layout: one JSON object per line with ts, level, service, logger, message, trace_id,
 * span_id (from the MDC that Micrometer Tracing fills) and every SLF4J key-value pair, redacted.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.LayoutBase;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Map;
import org.slf4j.event.KeyValuePair;

public class JsonLayout extends LayoutBase<ILoggingEvent> {

    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
            .withZone(ZoneOffset.UTC);
    private String service = "orders-java";

    public void setService(String service) {
        this.service = service;
    }

    @Override
    public String doLayout(ILoggingEvent e) {
        Map<String, String> mdc = e.getMDCPropertyMap();
        StringBuilder sb = new StringBuilder(256).append('{');
        put(sb, "ts", TS.format(Instant.ofEpochMilli(e.getTimeStamp())));
        put(sb, "level", e.getLevel().toString());
        put(sb, "service", service);
        put(sb, "logger", e.getLoggerName());
        put(sb, "message", Redactor.text(e.getFormattedMessage()));
        put(sb, "trace_id", mdc.getOrDefault("traceId", ""));
        put(sb, "span_id", mdc.getOrDefault("spanId", ""));
        if (e.getKeyValuePairs() != null) {
            for (KeyValuePair kv : e.getKeyValuePairs()) {
                if (kv.value instanceof Boolean || kv.value instanceof Number) {
                    sb.append(",\"").append(escape(kv.key)).append("\":").append(kv.value);
                } else {
                    put(sb, kv.key, Redactor.field(kv.key, kv.value));
                }
            }
        }
        return sb.append("}\n").toString();
    }

    private static void put(StringBuilder sb, String key, String value) {
        if (sb.length() > 1) {
            sb.append(',');
        }
        sb.append('"').append(escape(key)).append("\":");
        if (value == null) {
            sb.append("null");
        } else {
            sb.append('"').append(escape(value)).append('"');
        }
    }

    /** JSON string escaping: a newline in a value stays inside the value, so no line can be forged. */
    static String escape(String s) {
        StringBuilder out = new StringBuilder(s.length() + 8);
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.toString();
    }
}
