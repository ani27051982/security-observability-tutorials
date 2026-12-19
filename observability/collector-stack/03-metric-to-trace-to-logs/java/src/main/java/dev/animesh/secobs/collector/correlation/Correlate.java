/*
 * The investigation steps over the APIs' JSON: slow exemplars (Prometheus), the slowest child span (Tempo),
 * the logs of that trace (Loki).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.collector.correlation;

import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.JsonNode;

public final class Correlate {
    public record Exemplar(String traceId, double seconds, String le) {
    }

    public record SpanTiming(String name, String spanId, String parentId, double ms) {
    }

    public record LogLine(long ts, String severity, String spanId, String body) {
    }

    private Correlate() {
    }

    public static List<Exemplar> slowExemplars(JsonNode response, double thresholdS) {
        Map<String, Exemplar> found = new LinkedHashMap<>();
        for (JsonNode series : response.path("data")) {
            for (JsonNode ex : series.path("exemplars")) {
                double v = Double.parseDouble(ex.path("value").asString());
                String tid = ex.path("labels").path("trace_id").asString("");
                Exemplar prev = found.get(tid);
                if (v > thresholdS && !tid.isEmpty() && (prev == null || prev.seconds() < v)) {
                    found.put(tid, new Exemplar(tid, v, series.path("seriesLabels").path("le").asString("")));
                }
            }
        }
        return found.values().stream().sorted(Comparator.comparingDouble(Exemplar::seconds).reversed()).toList();
    }

    static String hex(String v, int size) {
        if (v == null || v.isEmpty()) {
            return "";
        }
        return v.length() == size * 2 ? v.toLowerCase() : HexFormat.of().formatHex(Base64.getDecoder().decode(v));
    }

    public static List<SpanTiming> spans(JsonNode trace) {
        JsonNode body = trace.has("trace") ? trace.get("trace") : trace;
        List<SpanTiming> out = new ArrayList<>();
        for (JsonNode rs : body.path("resourceSpans")) {
            for (JsonNode ss : rs.path("scopeSpans")) {
                for (JsonNode s : ss.path("spans")) {
                    double ms = (Long.parseLong(s.path("endTimeUnixNano").asString())
                            - Long.parseLong(s.path("startTimeUnixNano").asString())) / 1e6;
                    out.add(new SpanTiming(s.path("name").asString(), hex(s.path("spanId").asString(), 8),
                            hex(s.path("parentSpanId").asString(""), 8), ms));
                }
            }
        }
        return out;
    }

    public static SpanTiming slowestChild(JsonNode trace) {
        return spans(trace).stream().filter(s -> !s.parentId().isEmpty())
                .max(Comparator.comparingDouble(SpanTiming::ms)).orElseThrow();
    }

    public static List<LogLine> logLines(JsonNode response) {
        List<LogLine> out = new ArrayList<>();
        for (JsonNode stream : response.path("data").path("result")) {
            JsonNode labels = stream.path("stream");
            for (JsonNode v : stream.path("values")) {
                out.add(new LogLine(Long.parseLong(v.get(0).asString()), labels.path("severity_text").asString(""),
                        labels.path("span_id").asString(""), v.get(1).asString()));
            }
        }
        out.sort(Comparator.comparingLong(LogLine::ts));
        return out;
    }
}
