/*
 * Error budgets and burn rates over trailing windows, with O(1) window sums from prefix sums.
 * Same formulas as python/slo_budget/budget.py; the tests compare both against one golden file.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.budget;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class Budget {

    public static final Map<String, Integer> BURN_WINDOWS = burnWindows();

    private final Slo slo;
    private final int start;
    private final long[] total;
    private final long[] bad;

    public Budget(Slo slo, List<Bucket> buckets) {
        this.slo = slo;
        if (buckets.isEmpty()) {
            start = 0;
            total = new long[1];
            bad = new long[1];
            return;
        }
        start = buckets.get(0).minute();
        int n = buckets.get(buckets.size() - 1).minute() - start + 1;
        total = new long[n + 1];
        bad = new long[n + 1];
        long[] t = new long[n];
        long[] b = new long[n];
        for (Bucket bucket : buckets) {
            t[bucket.minute() - start] += bucket.total();
            b[bucket.minute() - start] += slo.bad(bucket);
        }
        for (int i = 0; i < n; i++) {
            total[i + 1] = total[i] + t[i];
            bad[i + 1] = bad[i] + b[i];
        }
    }

    /** {valid, bad} for the {@code minutes} minutes ending with {@code endMinute} (inclusive). */
    public long[] sums(int endMinute, int minutes) {
        int hi = Math.min(Math.max(endMinute - start + 1, 0), total.length - 1);
        int lo = Math.min(Math.max(endMinute - minutes - start + 1, 0), hi);
        return new long[] {total[hi] - total[lo], bad[hi] - bad[lo]};
    }

    public static double burnRate(long bad, long total, Slo slo) {
        return total == 0 ? 0.0 : ((double) bad / total) / slo.budgetRatio();
    }

    /** The report at the end of {@code atMinute}; keys match the Python version's JSON. */
    public Report report(int atMinute) {
        long[] w = sums(atMinute, slo.windowDays() * 1440);
        double allowed = slo.budgetRatio() * w[0];
        double consumed = allowed == 0 ? 0.0 : w[1] / allowed;
        Map<String, Double> burns = new LinkedHashMap<>();
        BURN_WINDOWS.forEach((name, minutes) -> {
            long[] s = sums(atMinute, minutes);
            burns.put(name, burnRate(s[1], s[0], slo));
        });
        double remaining = 1.0 - consumed;
        Double hoursLeft = burns.get("6h") > 0
                ? Math.max(remaining, 0.0) * slo.windowDays() * 24 / burns.get("6h") : null;
        double sli = w[0] == 0 ? 1.0 : 1.0 - (double) w[1] / w[0];
        return new Report(slo.name(), w[0], w[1], sli, allowed, consumed, remaining, burns, hoursLeft);
    }

    public record Report(String slo, long events, long bad, double sli, double allowedBad, double budgetConsumed,
                         double budgetRemaining, Map<String, Double> burnRates, Double hoursToExhaustion) {

        /** The same keys and rounding as the Python report. */
        public Map<String, Object> toMap(double target) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("slo", slo);
            m.put("target", target);
            m.put("events", events);
            m.put("bad", bad);
            m.put("sli", round(sli, 6));
            m.put("allowed_bad", round(allowedBad, 3));
            m.put("budget_consumed", round(budgetConsumed, 6));
            m.put("budget_remaining", round(budgetRemaining, 6));
            Map<String, Double> burns = new LinkedHashMap<>();
            burnRates.forEach((k, v) -> burns.put(k, round(v, 4)));
            m.put("burn_rates", burns);
            m.put("hours_to_exhaustion", hoursToExhaustion == null ? null : round(hoursToExhaustion, 2));
            return m;
        }
    }

    static double round(double v, int places) {
        // new BigDecimal(double) is the exact binary value, the same thing Python's round() rounds.
        return new java.math.BigDecimal(v).setScale(places, java.math.RoundingMode.HALF_EVEN).doubleValue();
    }

    private static Map<String, Integer> burnWindows() {
        Map<String, Integer> m = new LinkedHashMap<>();
        m.put("5m", 5);
        m.put("1h", 60);
        m.put("6h", 360);
        m.put("1d", 1440);
        m.put("3d", 4320);
        return java.util.Collections.unmodifiableMap(m);
    }
}
