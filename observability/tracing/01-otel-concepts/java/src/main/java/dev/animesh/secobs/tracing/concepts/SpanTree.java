/*
 * Renders finished spans as an indented tree and reports structural problems (orphans, two traces).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.concepts;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.sdk.trace.data.SpanData;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

public final class SpanTree {
    private SpanTree() {
    }

    public static List<String> render(List<SpanData> spans, List<String> show) {
        Set<String> ids = spans.stream().map(SpanData::getSpanId).collect(Collectors.toSet());
        Map<String, List<SpanData>> byParent = new HashMap<>();
        for (SpanData s : spans) {
            String parent = ids.contains(s.getParentSpanId()) ? s.getParentSpanId() : "";
            byParent.computeIfAbsent(parent, k -> new ArrayList<>()).add(s);
        }
        List<String> out = new ArrayList<>();
        walk(byParent, "", 0, show, out);
        return out;
    }

    private static void walk(Map<String, List<SpanData>> byParent, String parent, int depth, List<String> show,
                             List<String> out) {
        List<SpanData> children = new ArrayList<>(byParent.getOrDefault(parent, List.of()));
        children.sort(Comparator.comparingLong(SpanData::getStartEpochNanos).thenComparing(SpanData::getName));
        for (SpanData s : children) {
            StringBuilder line = new StringBuilder("  ".repeat(depth)).append(s.getName())
                    .append(" [").append(s.getKind()).append("] ").append(s.getStatus().getStatusCode());
            List<String> shown = new ArrayList<>();
            for (String key : show) {
                Object v = s.getAttributes().asMap().entrySet().stream()
                        .filter(e -> e.getKey().getKey().equals(key)).map(Map.Entry::getValue).findFirst().orElse(null);
                if (v != null) {
                    shown.add(key + "=" + v);
                }
            }
            if (!shown.isEmpty()) {
                line.append(" {").append(String.join(", ", shown)).append('}');
            }
            if (depth == 0 && s.getParentSpanContext().isValid()) {
                line.append(" (orphan)");
            }
            out.add(line.toString());
            walk(byParent, s.getSpanId(), depth + 1, show, out);
        }
    }

    public static List<String> problems(List<SpanData> spans) {
        List<String> problems = new ArrayList<>();
        if (spans.stream().map(SpanData::getTraceId).distinct().count() > 1) {
            problems.add("spans belong to more than one trace");
        }
        Map<String, SpanData> byId = spans.stream().collect(Collectors.toMap(SpanData::getSpanId, s -> s));
        long roots = spans.stream().filter(s -> !byId.containsKey(s.getParentSpanId())).count();
        if (roots != 1) {
            problems.add("expected one root, found " + roots);
        }
        for (SpanData s : spans) {
            SpanData p = byId.get(s.getParentSpanId());
            if (p != null && (s.getStartEpochNanos() < p.getStartEpochNanos() || s.getEndEpochNanos() > p.getEndEpochNanos())) {
                problems.add(s.getName() + " is not inside its parent " + p.getName());
            }
        }
        return problems;
    }

    static AttributeKey<String> key(String name) {
        return AttributeKey.stringKey(name);
    }
}
