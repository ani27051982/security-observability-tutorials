/*
 * Prometheus text: one probe's result with blackbox exporter names, and the prober-wide counters
 * (probes by result, failures by reason, last success) that make the success-rate SLI.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.synthetic;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

public class ProberMetrics {

    private final Map<String, Long> probes = new TreeMap<>();
    private final Map<String, Long> failures = new TreeMap<>();
    private final Map<String, Integer> lastSuccess = new TreeMap<>();
    private final Map<String, Prober.Result> last = new TreeMap<>();

    public ProberMetrics(List<String> checks) {
        for (String c : checks) {
            probes.put(series(c, "result", "failure"), 0L);
            probes.put(series(c, "result", "success"), 0L);
            lastSuccess.put(c, 0);
        }
    }

    public synchronized void record(Prober.Result r) {
        probes.merge(series(r.check(), "result", r.success() ? "success" : "failure"), 1L, Long::sum);
        if (!r.success()) {
            failures.merge(series(r.check(), "reason", r.reason()), 1L, Long::sum);
        }
        lastSuccess.put(r.check(), r.success() ? 1 : 0);
        last.put(r.check(), r);
    }

    public synchronized Map<String, Prober.Result> results() {
        return Map.copyOf(last);
    }

    public synchronized String text() {
        StringBuilder sb = new StringBuilder();
        sb.append("# HELP synthetic_probes_total Probes run, by check and result.\n# TYPE synthetic_probes_total counter\n");
        probes.forEach((k, v) -> sb.append("synthetic_probes_total").append(k).append(' ').append(v).append('\n'));
        sb.append("# HELP synthetic_probe_failures_total Failed probes by reason.\n");
        sb.append("# TYPE synthetic_probe_failures_total counter\n");
        failures.forEach((k, v) -> sb.append("synthetic_probe_failures_total").append(k).append(' ').append(v).append('\n'));
        sb.append("# HELP synthetic_probe_success 1 if the last probe of the check succeeded.\n");
        sb.append("# TYPE synthetic_probe_success gauge\n");
        lastSuccess.forEach((k, v) -> sb.append("synthetic_probe_success{check=\"").append(k).append("\"} ")
                .append(v).append('\n'));
        return sb.toString();
    }

    public static String probeText(Prober.Result r) {
        return "# HELP probe_success Displays whether or not the probe was a success\n# TYPE probe_success gauge\n"
                + "probe_success " + (r.success() ? 1 : 0) + "\n"
                + "# HELP probe_duration_seconds Returns how long the probe took to complete in seconds\n"
                + "# TYPE probe_duration_seconds gauge\n"
                + String.format(Locale.ROOT, "probe_duration_seconds %.6f%n", r.durationS())
                + "# HELP probe_http_status_code Response HTTP status code\n# TYPE probe_http_status_code gauge\n"
                + "probe_http_status_code " + r.statusCode() + "\n";
    }

    static String series(String check, String label, String value) {
        return "{check=\"" + check + "\"," + label + "=\"" + value + "\"}";
    }
}
