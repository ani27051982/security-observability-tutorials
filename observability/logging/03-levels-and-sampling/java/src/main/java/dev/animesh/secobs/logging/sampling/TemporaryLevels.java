/*
 * Changes a logger's level through Spring Boot's LoggingSystem for a limited time and remembers the level to
 * go back to. expire() runs on every request (LevelExpiryFilter), so a forgotten DEBUG reverts by itself.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.sampling;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

import org.springframework.boot.logging.LogLevel;
import org.springframework.boot.logging.LoggerConfiguration;
import org.springframework.boot.logging.LoggingSystem;

class TemporaryLevels {

    static final long MAX_TTL_SECONDS = 3600;
    static final Set<String> LEVELS = Set.of("TRACE", "DEBUG", "INFO", "WARN", "ERROR");

    record Override(String logger, LogLevel previous, LogLevel level, long expiresAtNanos) {
    }

    private final LoggingSystem logging;
    private final LongSupplier nanos;
    final Map<String, Override> active = new ConcurrentHashMap<>();

    TemporaryLevels(LoggingSystem logging, LongSupplier nanos) {
        this.logging = logging;
        this.nanos = nanos;
    }

    Override set(String logger, String level, long ttlSeconds) {
        String upper = level == null ? "" : level.toUpperCase(Locale.ROOT);
        if (!LEVELS.contains(upper)) {
            throw new IllegalArgumentException("unknown level " + level);
        }
        if (ttlSeconds <= 0 || ttlSeconds > MAX_TTL_SECONDS) {
            throw new IllegalArgumentException("ttl must be between 1 and " + MAX_TTL_SECONDS + " seconds");
        }
        Override existing = active.get(logger);
        LoggerConfiguration current = logging.getLoggerConfiguration(logger);
        LogLevel previous = existing != null ? existing.previous()
                : current == null ? null : current.getConfiguredLevel();
        Override o = new Override(logger, previous, LogLevel.valueOf(upper), nanos.getAsLong() + ttlSeconds * 1_000_000_000L);
        logging.setLogLevel(logger, o.level());
        active.put(logger, o);
        return o;
    }

    List<String> expire() {
        long now = nanos.getAsLong();
        List<String> reverted = new ArrayList<>();
        for (Override o : List.copyOf(active.values())) {
            if (now >= o.expiresAtNanos()) {
                logging.setLogLevel(o.logger(), o.previous()); // null: back to inheriting from the parent
                active.remove(o.logger());
                reverted.add(o.logger());
            }
        }
        return reverted;
    }

    String effective(String logger) {
        LoggerConfiguration c = logging.getLoggerConfiguration(logger);
        return c.getEffectiveLevel().name();
    }
}
