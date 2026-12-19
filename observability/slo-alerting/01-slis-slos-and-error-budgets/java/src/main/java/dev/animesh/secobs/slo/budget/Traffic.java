/*
 * Deterministic minute buckets from scenario.yaml: the same LCG and arithmetic as traffic.py,
 * so both languages replay identical data.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.budget;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

public final class Traffic {

    private long state;

    Traffic(long seed) {
        state = seed;
    }

    /** Knuth's MMIX LCG (wraps at 2^64 like the Python mask); the top 31 bits. */
    long next() {
        state = state * 6364136223846793005L + 1442695040888963407L;
        return state >>> 33;
    }

    static int requestsPerMinute(int minute) {
        int hour = (minute / 60) % 24;
        return 500 + 50 * Math.min(hour, 24 - hour);
    }

    long count(long total, long ppm) {
        long product = total * ppm;
        return product / 1_000_000 + (next() % 1_000_000 < product % 1_000_000 ? 1 : 0);
    }

    @SuppressWarnings("unchecked")
    public static List<Bucket> generate(Map<String, Object> scenario) {
        Traffic rng = new Traffic(((Number) scenario.get("seed")).longValue());
        int minutes = ((Number) scenario.get("days")).intValue() * 1440;
        Map<String, Object> base = (Map<String, Object>) scenario.get("baseline");
        long[] errorPpm = new long[minutes];
        long[] slowPpm = new long[minutes];
        Arrays.fill(errorPpm, ((Number) base.get("error_ppm")).longValue());
        Arrays.fill(slowPpm, ((Number) base.get("slow_ppm")).longValue());
        for (Map<String, Object> inc : (List<Map<String, Object>>) scenario.getOrDefault("incidents", List.of())) {
            String[] hhmm = ((String) inc.get("start")).split(":");
            int start = ((Number) inc.get("day")).intValue() * 1440 + Integer.parseInt(hhmm[0]) * 60
                    + Integer.parseInt(hhmm[1]);
            for (int m = start; m < start + ((Number) inc.get("minutes")).intValue(); m++) {
                if (inc.containsKey("error_ppm")) {
                    errorPpm[m] = ((Number) inc.get("error_ppm")).longValue();
                }
                if (inc.containsKey("slow_ppm")) {
                    slowPpm[m] = ((Number) inc.get("slow_ppm")).longValue();
                }
            }
        }
        List<Bucket> out = new ArrayList<>(minutes);
        for (int m = 0; m < minutes; m++) {
            long total = requestsPerMinute(m);
            long errors = rng.count(total, errorPpm[m]);
            long slow = rng.count(total - errors, slowPpm[m]);
            out.add(new Bucket(m, total, errors, slow));
        }
        return out;
    }

    public static Map<String, Object> load(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            return new Yaml(new SafeConstructor(new LoaderOptions())).load(in);
        }
    }
}
