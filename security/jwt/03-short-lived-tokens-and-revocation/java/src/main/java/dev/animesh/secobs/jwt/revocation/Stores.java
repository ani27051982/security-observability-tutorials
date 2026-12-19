// The deny-list by jti (entries live until the token would expire) and per-user token versions.
// In memory, so per process: shared stores (Redis in the Python version) are what replicas need.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.revocation;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

public final class Stores {
    private Stores() {}

    public static final class DenyList {
        private final Map<String, Long> entries = new ConcurrentHashMap<>();
        private final LongSupplier clock;
        private final long leeway;
        private int peak;

        public DenyList(LongSupplier clock, long leeway) {
            this.clock = clock;
            this.leeway = leeway;
        }

        public synchronized void revoke(String jti, long exp) {
            if (exp + leeway > clock.getAsLong()) {
                entries.put(jti, exp + leeway);
                peak = Math.max(peak, entries.size());
            }
        }

        public boolean isRevoked(String jti) {
            purge();
            return entries.containsKey(jti);
        }

        public synchronized void purge() {
            long now = clock.getAsLong();
            entries.values().removeIf(until -> until <= now);
        }

        public int size() {
            purge();
            return entries.size();
        }

        public int peak() {
            return peak;
        }
    }

    public static final class Versions {
        private final Map<String, Integer> versions = new ConcurrentHashMap<>();

        public int current(String sub) {
            return versions.getOrDefault(sub, 0);
        }

        public int bump(String sub) {
            return versions.merge(sub, 1, Integer::sum);
        }
    }
}
