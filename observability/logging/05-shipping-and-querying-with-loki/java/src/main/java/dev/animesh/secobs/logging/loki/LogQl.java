/*
 * LogQL built from user input, the same way as the Python logql.py: every value becomes a quoted string
 * literal, every name is checked against the label grammar, so input can never add "or" to the query.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.loki;

import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

public final class LogQl {

    static final Pattern LABEL_NAME = Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*$");

    private LogQl() {
    }

    public static String quote(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (char ch : value.toCharArray()) {
            switch (ch) {
                case '"', '\\' -> out.append('\\').append(ch);
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (ch < 0x20 || ch == 0x7f) {
                        out.append(String.format("\\x%02x", (int) ch));
                    } else {
                        out.append(ch);
                    }
                }
            }
        }
        return out.append('"').toString();
    }

    public static String name(String label) {
        if (!LABEL_NAME.matcher(label).matches()) {
            throw new IllegalArgumentException("not a label name: " + label);
        }
        return label;
    }

    public static String selector(Map<String, String> labels) {
        if (labels.isEmpty()) {
            throw new IllegalArgumentException("a stream selector needs at least one label");
        }
        return new TreeMap<>(labels).entrySet().stream().map(e -> name(e.getKey()) + "=" + quote(e.getValue()))
                .collect(Collectors.joining(", ", "{", "}"));
    }

    public static String logs(Map<String, String> stream, Map<String, String> fields) {
        StringBuilder q = new StringBuilder(selector(stream));
        new TreeMap<>(fields).forEach((k, v) -> q.append(" | ").append(name(k)).append('=').append(quote(v)));
        return q.toString();
    }
}
