/*
 * One minute of request counts: valid events, 5xx errors, and non-error answers over the threshold.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.budget;

import java.util.List;
import java.util.TreeMap;

public record Bucket(int minute, long total, long errors, long slow) {

    /** A request as the API receives it; ts in seconds. */
    public record Request(double ts, int status, double latencyMs, String path) { }

    /** Health checks and scrapes are not user traffic. */
    static boolean valid(Request r) {
        return !(r.path().startsWith("/healthz") || r.path().startsWith("/metrics"));
    }

    /** Fold requests into per-minute buckets, oldest first. */
    public static List<Bucket> of(List<Request> requests, double thresholdMs) {
        TreeMap<Integer, long[]> counts = new TreeMap<>();
        for (Request r : requests) {
            if (!valid(r)) {
                continue;
            }
            long[] c = counts.computeIfAbsent((int) Math.floor(r.ts() / 60), k -> new long[3]);
            c[0]++;
            if (r.status() >= 500) {
                c[1]++;
            } else if (r.latencyMs() > thresholdMs) {
                c[2]++;
            }
        }
        return counts.entrySet().stream()
                .map(e -> new Bucket(e.getKey(), e.getValue()[0], e.getValue()[1], e.getValue()[2])).toList();
    }
}
