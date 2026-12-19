/*
 * An SLO: availability (bad = 5xx) or latency (bad = slower than the threshold) over a window.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.budget;

public record Slo(String name, String kind, double target, int windowDays, Double thresholdMs) {

    public Slo {
        if (!kind.equals("availability") && !kind.equals("latency")) {
            throw new IllegalArgumentException("unknown SLO kind " + kind);
        }
        if (target <= 0 || target >= 1) {
            throw new IllegalArgumentException("target must be between 0 and 1 (exclusive); 100% leaves no budget");
        }
        if (kind.equals("latency") && thresholdMs == null) {
            throw new IllegalArgumentException("a latency SLO needs thresholdMs");
        }
    }

    /** The share of events allowed to be bad: 1 - target, rounded like the Python version. */
    public double budgetRatio() {
        return Math.round((1.0 - target) * 1e12) / 1e12;
    }

    /** Bad events in one bucket: errors for availability, slow answers for latency. */
    public long bad(Bucket b) {
        return kind.equals("availability") ? b.errors() : b.slow();
    }
}
