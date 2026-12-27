/*
 * One span shape for Jaeger's v3 API ("result", hex ids) and Tempo's v2 API ("trace", base64 ids), and a tree printer.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.backends;

import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import tools.jackson.databind.JsonNode;

public final class TraceModel {
    public record Span(String traceId, String spanId, String parentId, String name, String kind, String status,
                       long start, String service, Map<String, String> attributes) {
    }

    static final List<String> KINDS = List.of("UNSPECIFIED", "INTERNAL", "SERVER", "CLIENT", "PRODUCER", "CONSUMER");
    static final List<String> STATUS = List.of("UNSET", "OK", "ERROR");

    private TraceModel() {
    }

    /** OTLP/JSON enums arrive as numbers (both backends here) or as names ("SPAN_KIND_SERVER"). */
    static String enumName(JsonNode node, List<String> names, String prefix) {
        if (node.isMissingNode() || node.isNull()) {
            return names.get(0);
        }
        return node.isNumber() ? names.get(node.asInt()) : node.asString().replace(prefix, "");
    }

    static String hexId(String value, int size) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        if (value.length() == size * 2 && value.chars().allMatch(c -> Character.digit(c, 16) >= 0)) {
            return value.toLowerCase();
        }
        byte[] raw = Base64.getDecoder().decode(value);
        if (raw.length != size) {
            throw new IllegalArgumentException("id " + value + " is " + raw.length + " bytes, expected " + size);
        }
        return HexFormat.of().formatHex(raw);
    }

    static String value(JsonNode v) {
        if (v.isEmpty()) {
            return "";
        }
        if (v.has("arrayValue")) {  // Jackson 3's asString() throws on an array or an object
            return v.path("arrayValue").path("values").valueStream().map(TraceModel::value).toList().toString();
        }
        JsonNode only = v.properties().iterator().next().getValue();
        return only.isContainer() ? only.toString() : only.asString();
    }

    static Map<String, String> attributes(JsonNode list) {
        Map<String, String> out = new LinkedHashMap<>();
        for (JsonNode kv : list) {
            out.put(kv.path("key").asString(), value(kv.path("value")));
        }
        return out;
    }

    public static List<Span> parse(JsonNode doc) {
        JsonNode body = doc.has("result") ? doc.get("result") : doc.has("trace") ? doc.get("trace") : doc;
        List<Span> out = new ArrayList<>();
        for (JsonNode rs : body.path("resourceSpans")) {
            String service = attributes(rs.path("resource").path("attributes")).getOrDefault("service.name", "");
            for (JsonNode ss : rs.path("scopeSpans")) {
                for (JsonNode sp : ss.path("spans")) {
                    out.add(new Span(hexId(sp.path("traceId").asString(), 16), hexId(sp.path("spanId").asString(), 8),
                            hexId(sp.path("parentSpanId").asString(""), 8), sp.path("name").asString(),
                            enumName(sp.path("kind"), KINDS, "SPAN_KIND_"),
                            enumName(sp.path("status").path("code"), STATUS, "STATUS_CODE_"),
                            Long.parseLong(sp.path("startTimeUnixNano").asString("0")), service,
                            attributes(sp.path("attributes"))));
                }
            }
        }
        return out;
    }

    public static List<String> tree(List<Span> spans) {
        Set<String> ids = spans.stream().map(Span::spanId).collect(Collectors.toSet());
        Map<String, List<Span>> kids = spans.stream()
                .collect(Collectors.groupingBy(s -> ids.contains(s.parentId()) ? s.parentId() : ""));
        List<String> lines = new ArrayList<>();
        walk(kids, "", 0, lines);
        return lines;
    }

    private static void walk(Map<String, List<Span>> kids, String parent, int depth, List<String> lines) {
        for (Span s : kids.getOrDefault(parent, List.of()).stream().sorted(Comparator.comparingLong(Span::start)).toList()) {
            lines.add("  ".repeat(depth) + s.service() + ": " + s.name() + " [" + s.kind() + "] " + s.status());
            walk(kids, s.spanId(), depth + 1, lines);
        }
    }
}
