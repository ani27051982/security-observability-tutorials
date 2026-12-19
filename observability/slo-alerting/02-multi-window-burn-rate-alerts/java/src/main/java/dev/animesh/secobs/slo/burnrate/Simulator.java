/*
 * Minute-by-minute simulation of a burn-rate alert (same rules as python/slo_burnrate/simulate.py):
 * pending from the first minute the condition holds, firing once it has held for "for".
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.burnrate;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class Simulator {

    private Simulator() { }

    /** firstFiring and resolved are minute indexes, or null. */
    public record Outcome(Integer firstFiring, Integer resolved) { }

    public static Outcome simulate(Spec spec, Spec.Alert alert, double[] ratios, boolean shortWindow) {
        double[] prefix = new double[ratios.length + 1];
        for (int i = 0; i < ratios.length; i++) {
            prefix[i + 1] = prefix[i] + ratios[i];
        }
        int longM = alert.longSecs() / 60;
        int shortM = alert.shortSecs() / 60;
        int forM = alert.forSecs() / 60;
        double threshold = alert.burnRate() * spec.budgetRatio();
        Integer pendingSince = null;
        Integer firstFiring = null;
        for (int t = 0; t < ratios.length; t++) {
            boolean holds = mean(prefix, t, longM) > threshold && (!shortWindow || mean(prefix, t, shortM) > threshold);
            if (holds) {
                pendingSince = pendingSince == null ? t : pendingSince;
                if (firstFiring == null && t - pendingSince >= forM) {
                    firstFiring = t;
                }
            } else {
                pendingSince = null;
                if (firstFiring != null) {
                    return new Outcome(firstFiring, t);
                }
            }
        }
        return new Outcome(firstFiring, null);
    }

    static double mean(double[] prefix, int t, int minutes) {
        int lo = Math.max(t + 1 - minutes, 0);
        return (prefix[t + 1] - prefix[lo]) / (t + 1 - lo);
    }

    static double[] series(double[][] segments) {
        List<Double> out = new ArrayList<>();
        for (double[] seg : segments) {
            for (int i = 0; i < (int) seg[1]; i++) {
                out.add(seg[0]);
            }
        }
        return out.stream().mapToDouble(Double::doubleValue).toArray();
    }

    static int history(Spec spec) {
        return spec.alerts().stream().mapToInt(Spec.Alert::longSecs).max().orElse(0) / 60;
    }

    /** One row of the detection table: minutes from onset to firing, and the budget spent by then. */
    public static Map<String, Object> detection(Spec spec, double burn, int horizonMinutes) {
        int history = history(spec);
        double[] ratios = series(new double[][] {{0.1 * spec.budgetRatio(), history},
                {burn * spec.budgetRatio(), horizonMinutes}});
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("burn_rate", burn);
        row.put("budget_gone_in_hours", BurnRateRules.round(spec.windowDays() * 24 / burn, 1));
        for (Spec.Alert a : spec.alerts()) {
            Outcome o = simulate(spec, a, ratios, true);
            if (o.firstFiring() == null) {
                row.put(a.name(), null);
            } else {
                int minutes = o.firstFiring() - history + 1;
                row.put(a.name(), Map.of("minutes", minutes, "budget_spent_pct",
                        BurnRateRules.round(burn * minutes / (spec.windowDays() * 1440.0) * 100, 2)));
            }
        }
        return row;
    }

    /** A total outage: when each alert fires and how long it keeps paging after recovery. */
    public static Map<String, Object> outageReset(Spec spec, int outageMinutes) {
        int history = history(spec);
        double base = 0.1 * spec.budgetRatio();
        double[] ratios = series(new double[][] {{base, history}, {1.0, outageMinutes}, {base, 8 * 60}});
        Map<String, Object> out = new LinkedHashMap<>();
        for (Spec.Alert a : spec.alerts()) {
            for (boolean shortWindow : new boolean[] {true, false}) {
                Outcome o = simulate(spec, a, ratios, shortWindow);
                Map<String, Object> r = new LinkedHashMap<>();
                r.put("fires_after_onset_min", o.firstFiring() == null ? null : o.firstFiring() - history + 1);
                r.put("still_firing_after_recovery_min",
                        o.resolved() == null ? null : o.resolved() - history - outageMinutes);
                out.put(a.name() + (shortWindow ? " (multi-window)" : " (long window only)"), r);
            }
        }
        return out;
    }

    static double[] constant(double value, int minutes) {
        double[] d = new double[minutes];
        Arrays.fill(d, value);
        return d;
    }
}
