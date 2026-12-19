/*
 * The SLO spec from slo-spec.yaml, and Prometheus durations ("1h" <-> 3600 seconds).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.burnrate;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

public record Spec(String service, String slo, double target, int windowDays, String errors, String total,
                   List<Alert> alerts) {

    public record Alert(String name, String severity, int longSecs, int shortSecs, double burnRate, int forSecs) { }

    static final Map<String, Integer> UNITS = units();
    private static final Pattern DURATION = Pattern.compile("(\\d+)([dhms])");

    public double budgetRatio() {
        return 1.0 - target;
    }

    public double budgetSpentAtThreshold(Alert a) {
        return a.burnRate() * a.longSecs() / (windowDays * 86400.0);
    }

    static int seconds(String duration) {
        Matcher m = DURATION.matcher(duration);
        if (!m.matches()) {
            throw new IllegalArgumentException("bad duration " + duration);
        }
        return Integer.parseInt(m.group(1)) * UNITS.get(m.group(2));
    }

    static String duration(int secs) {
        if (secs <= 0) {
            throw new IllegalArgumentException("a duration must be positive");
        }
        String unit = UNITS.entrySet().stream().filter(e -> secs % e.getValue() == 0).findFirst().orElseThrow().getKey();
        return secs / UNITS.get(unit) + unit;
    }

    /** 14.4 -> "14.4", 6.0 -> "6". */
    static String number(double x) {
        return BigDecimal.valueOf(x).stripTrailingZeros().toPlainString();
    }

    @SuppressWarnings("unchecked")
    static Spec parse(Map<String, Object> doc) {
        List<Alert> alerts = new ArrayList<>();
        for (Map<String, Object> a : (List<Map<String, Object>>) doc.get("alerts")) {
            Alert alert = new Alert((String) a.get("name"), (String) a.get("severity"), seconds((String) a.get("long")),
                    seconds((String) a.get("short")), ((Number) a.get("burn_rate")).doubleValue(),
                    seconds((String) a.get("for")));
            if (alert.shortSecs() >= alert.longSecs()) {
                throw new IllegalArgumentException(alert.name() + ": the short window must be shorter than the long one");
            }
            alerts.add(alert);
        }
        Map<String, Object> s = (Map<String, Object>) doc.get("slo");
        return new Spec((String) doc.get("service"), (String) s.get("name"), ((Number) s.get("target")).doubleValue(),
                ((Number) s.getOrDefault("window_days", 30)).intValue(), (String) s.get("errors"),
                (String) s.get("total"), List.copyOf(alerts));
    }

    public static Spec load(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            return parse(new Yaml(new SafeConstructor(new LoaderOptions())).load(in));
        }
    }

    private static Map<String, Integer> units() {
        Map<String, Integer> m = new LinkedHashMap<>();
        m.put("d", 86400);
        m.put("h", 3600);
        m.put("m", 60);
        m.put("s", 1);
        return java.util.Collections.unmodifiableMap(m);
    }
}
