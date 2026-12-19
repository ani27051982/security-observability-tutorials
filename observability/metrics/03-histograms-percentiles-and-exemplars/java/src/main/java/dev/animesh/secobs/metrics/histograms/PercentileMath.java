/*
 * The same arithmetic as the Python quantiles.py: exact nearest-rank, PromQL's histogram_quantile on cumulative
 * buckets, and the average of per-instance percentiles that the lesson warns against.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.histograms;

import java.util.Arrays;
import java.util.List;

public final class PercentileMath {

    public static final double[] SLO_BUCKETS = {0.025, 0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.75, 1.0, 1.5, 2.0};

    private PercentileMath() {
    }

    public static double exact(double[] samples, double q) {
        double[] sorted = samples.clone();
        Arrays.sort(sorted);
        return sorted[Math.max(0, (int) Math.ceil(q * sorted.length) - 1)];
    }

    /** cumulative has one entry per bound plus +Inf. */
    public static double classic(double[] bounds, long[] cumulative, double q) {
        long total = cumulative[cumulative.length - 1];
        if (total == 0) {
            return Double.NaN;
        }
        double rank = q * total;
        int i = 0;
        while (cumulative[i] < rank) {
            i++;
        }
        if (i == bounds.length) {
            return bounds[bounds.length - 1];
        }
        double lower = i > 0 ? bounds[i - 1] : 0.0;
        long below = i > 0 ? cumulative[i - 1] : 0;
        return lower + (bounds[i] - lower) * (rank - below) / (cumulative[i] - below);
    }

    public static long[] cumulative(double[] samples, double[] bounds) {
        long[] out = new long[bounds.length + 1];
        for (double v : samples) {
            int i = 0;
            while (i < bounds.length && v > bounds[i]) {
                i++;
            }
            for (int j = i; j < out.length; j++) {
                out[j]++;
            }
        }
        return out;
    }

    public static double averageOf(List<Double> perInstance) {
        return perInstance.stream().mapToDouble(Double::doubleValue).average().orElse(Double.NaN);
    }
}
