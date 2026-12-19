// A token bucket per key: a burst of `capacity`, then `rate` per second; the exact wait when empty.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.ratelimit;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.DoubleSupplier;

public class TokenBucket {
    public record Decision(boolean allowed, int remaining, int retryAfter, int limit) {}

    private record State(double tokens, double at) {}

    private final int capacity;
    private final double rate;
    private final DoubleSupplier clock;
    private final Map<String, State> state = new ConcurrentHashMap<>();

    public TokenBucket(int capacity, double rate, DoubleSupplier clock) {
        if (capacity < 1 || rate <= 0) {
            throw new IllegalArgumentException("capacity must be >= 1 and rate > 0");
        }
        this.capacity = capacity;
        this.rate = rate;
        this.clock = clock;
    }

    static int waitSeconds(double missing, double rate) {
        return Math.max(1, (int) Math.ceil(missing / rate - 1e-9));
    }

    public Decision take(String key) {
        double now = clock.getAsDouble();
        Decision[] out = new Decision[1];
        state.compute(key, (k, s) -> {
            double tokens = s == null ? capacity : Math.min(capacity, s.tokens() + (now - s.at()) * rate);
            if (tokens >= 1) {
                out[0] = new Decision(true, (int) (tokens - 1), 0, capacity);
                return new State(tokens - 1, now);
            }
            out[0] = new Decision(false, (int) tokens, waitSeconds(1 - tokens, rate), capacity);
            return new State(tokens, now);
        });
        return out[0];
    }
}
