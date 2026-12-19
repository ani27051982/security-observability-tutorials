/*
 * Counts failures (bad tokens per client IP, other users' order ids per user) in a sliding window
 * and locks a key out for a while once it reaches the limit.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;
import java.util.function.LongSupplier;

public class AbuseGuard {

    private final int maxFailures;
    private final long windowMs;
    private final long lockMs;
    private final LongSupplier clock;
    private final Map<String, Deque<Long>> failures = new HashMap<>();
    private final Map<String, Long> lockedUntil = new HashMap<>();

    public AbuseGuard(int maxFailures, long windowMs, long lockMs, LongSupplier clock) {
        this.maxFailures = maxFailures;
        this.windowMs = windowMs;
        this.lockMs = lockMs;
        this.clock = clock;
    }

    public synchronized boolean locked(String key) {
        return lockedUntil.getOrDefault(key, Long.MIN_VALUE) > clock.getAsLong();
    }

    /** Record one failure; true when this failure locks the key. */
    public synchronized boolean fail(String key) {
        long now = clock.getAsLong();
        Deque<Long> q = failures.computeIfAbsent(key, k -> new ArrayDeque<>());
        q.addLast(now);
        while (!q.isEmpty() && q.peekFirst() <= now - windowMs) {
            q.pollFirst();
        }
        if (q.size() >= maxFailures) {
            lockedUntil.put(key, now + lockMs);
            q.clear();
            return true;
        }
        return false;
    }

    public long lockSeconds() {
        return lockMs / 1000;
    }
}
