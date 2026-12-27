/*
 * Generates the SLO recording rules and multi-window burn-rate alerts, the same structure as metrics_promql/slo.py.
 * main() prints the YAML; the test checks it against the committed rules/slo-rules.yml.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.promql;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.Yaml;

public final class SloRules {

    public record Slo(String name, String job, double objective) {
        public double budget() {
            return BigDecimal.ONE.subtract(BigDecimal.valueOf(objective)).doubleValue();
        }
    }

    record BurnAlert(String severity, String longWindow, String shortWindow, double burn) {
    }

    static final List<String> WINDOWS = List.of("5m", "30m", "1h", "2h", "6h", "1d", "3d");
    static final List<BurnAlert> BURN_ALERTS = List.of(new BurnAlert("page", "1h", "5m", 14.4),
            new BurnAlert("page", "6h", "30m", 6.0), new BurnAlert("ticket", "1d", "2h", 3.0),
            new BurnAlert("ticket", "3d", "6h", 1.0));
    static final String METRIC = "http_server_requests_seconds_count";
    public static final Slo ORDERS = new Slo("OrdersAvailability", "orders", 0.999);

    private SloRules() {
    }

    static String ratio(String window) {
        return "slo:sli_error:ratio_rate" + window;
    }

    static Map<String, Object> map(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    static List<Map<String, Object>> recordings(Slo slo) {
        String sel = "job=\"" + slo.job() + "\"";
        List<Map<String, Object>> rules = new ArrayList<>(List.of(
                map("record", "job:http_server_requests:rate1m", "expr", "sum by (job) (rate(" + METRIC + "[1m]))"),
                map("record", "job:http_server_requests_errors:ratio_rate1m", "expr",
                        "(sum by (job) (rate(" + METRIC + "{outcome=\"SERVER_ERROR\"}[1m])) or sum by (job) (rate(" + METRIC
                                + "[1m])) * 0) / sum by (job) (rate(" + METRIC + "[1m]))"),
                map("record", "job:http_server_requests_seconds:p99_rate1m", "expr",
                        "histogram_quantile(0.99, sum by (job, le) (rate(http_server_requests_seconds_bucket[1m])))")));
        for (String w : WINDOWS) { // "or ... * 0": without a single error the numerator would be empty
            String total = "sum(rate(" + METRIC + "{" + sel + "}[" + w + "]))";
            rules.add(map("record", ratio(w), "expr", "(sum(rate(" + METRIC + "{" + sel + ",outcome=\"SERVER_ERROR\"}[" + w
                    + "])) or " + total + " * 0) / " + total, "labels", map("slo", slo.name())));
        }
        return rules;
    }

    static List<Map<String, Object>> alerts(Slo slo, String pageFor, String ticketFor) {
        List<Map<String, Object>> rules = new ArrayList<>();
        for (String severity : List.of("page", "ticket")) {
            String expr = BURN_ALERTS.stream().filter(a -> a.severity().equals(severity))
                    .map(a -> "(" + ratio(a.longWindow()) + "{slo=\"" + slo.name() + "\"} > (" + a.burn() + " * " + slo.budget()
                            + ") and " + ratio(a.shortWindow()) + "{slo=\"" + slo.name() + "\"} > (" + a.burn() + " * "
                            + slo.budget() + "))")
                    .collect(Collectors.joining("\nor\n"));
            rules.add(map("alert", slo.name() + "ErrorBudgetBurn" + ("page".equals(severity) ? "Fast" : "Slow"),
                    "expr", expr, "for", "page".equals(severity) ? pageFor : ticketFor,
                    "labels", map("severity", severity, "slo", slo.name()),
                    "annotations", map("summary", slo.job() + " is burning its "
                            + BigDecimal.valueOf(slo.objective() * 100).stripTrailingZeros().toPlainString()
                            + "% availability error budget",
                            "runbook", "observability/metrics/05-promql-and-recording-rules/README.md")));
        }
        return rules;
    }

    public static Map<String, Object> generate(Slo slo, String pageFor, String ticketFor) {
        return map("groups", List.of(
                map("name", slo.name() + "-recordings", "interval", "30s", "rules", recordings(slo)),
                map("name", slo.name() + "-alerts", "rules", alerts(slo, pageFor, ticketFor))));
    }

    public static String toYaml(Map<String, Object> rules) {
        DumperOptions options = new DumperOptions();
        options.setDefaultFlowStyle(DumperOptions.FlowStyle.BLOCK);
        options.setWidth(1000);
        return new Yaml(options).dump(rules);
    }

    public static void main(String[] args) {
        System.out.print(toYaml(generate(ORDERS, "2m", "15m")));
    }
}
