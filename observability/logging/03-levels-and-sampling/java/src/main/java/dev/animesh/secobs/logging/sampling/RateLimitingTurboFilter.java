/*
 * A Logback TurboFilter: a token bucket per (logger, message) for the named noisy events, so a hot loop
 * cannot flood the log. WARN and above always pass. When a line gets through after others were dropped,
 * one "log.suppressed" line says how many, so the volume stays visible.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.sampling;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.turbo.TurboFilter;
import ch.qos.logback.core.spi.FilterReply;

import org.slf4j.LoggerFactory;
import org.slf4j.Marker;

public class RateLimitingTurboFilter extends TurboFilter {

    private final double perSecond;
    private final double burst;
    private final Set<String> events;
    private final LongSupplier nanos;
    private final Map<String, double[]> buckets = new ConcurrentHashMap<>(); // key -> {tokens, last nanos}
    private final Map<String, Integer> suppressed = new ConcurrentHashMap<>();

    public RateLimitingTurboFilter(double perSecond, Set<String> events, LongSupplier nanos) {
        this.perSecond = perSecond;
        this.burst = Math.max(1, perSecond);
        this.events = events;
        this.nanos = nanos;
    }

    @Override
    public FilterReply decide(Marker marker, Logger logger, Level level, String format, Object[] params, Throwable t) {
        if (format == null || level.isGreaterOrEqual(Level.WARN) || !events.contains(format)
                || !logger.isEnabledFor(level)) {
            return FilterReply.NEUTRAL;
        }
        String key = logger.getName() + "|" + format;
        long now = nanos.getAsLong();
        boolean allowed;
        synchronized (buckets) {
            double[] b = buckets.computeIfAbsent(key, k -> new double[] {burst, now});
            b[0] = Math.min(burst, b[0] + (now - b[1]) / 1e9 * perSecond);
            b[1] = now;
            allowed = b[0] >= 1.0;
            if (allowed) {
                b[0] -= 1.0;
            }
        }
        if (!allowed) {
            suppressed.merge(key, 1, Integer::sum);
            return FilterReply.DENY;
        }
        Integer dropped = suppressed.remove(key);
        if (dropped != null) {
            LoggerFactory.getLogger("log.ratelimit").atInfo().addKeyValue("suppressed_event", format)
                    .addKeyValue("suppressed", dropped).log("log.suppressed");
        }
        return FilterReply.NEUTRAL;
    }

    int pending(String loggerName, String event) {
        return suppressed.getOrDefault(loggerName + "|" + event, 0);
    }
}
