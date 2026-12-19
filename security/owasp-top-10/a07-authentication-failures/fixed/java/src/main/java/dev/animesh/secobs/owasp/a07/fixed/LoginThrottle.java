// Failed-login counters per submitted username (lockout) and per client address (throttle).
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a07.fixed;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.OptionalLong;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

@Component
public class LoginThrottle {
    static final int MAX_PER_USER = 5;
    static final Duration LOCKOUT = Duration.ofMinutes(15);
    static final int MAX_PER_CLIENT = 20;
    static final Duration CLIENT_WINDOW = Duration.ofMinutes(10);

    private final Map<String, Deque<Instant>> byUser = new ConcurrentHashMap<>();
    private final Map<String, Deque<Instant>> byClient = new ConcurrentHashMap<>();
    private final Clock clock;

    public LoginThrottle(Clock clock) {
        this.clock = clock;
    }

    /** Seconds to wait before the next attempt, or empty when the attempt may go ahead. */
    public synchronized OptionalLong retryAfter(String username, String client) {
        OptionalLong user = check(byUser.get(username), MAX_PER_USER, LOCKOUT);
        return user.isPresent() ? user : check(byClient.get(client), MAX_PER_CLIENT, CLIENT_WINDOW);
    }

    private OptionalLong check(Deque<Instant> events, int max, Duration window) {
        if (events == null) return OptionalLong.empty();
        Instant now = clock.instant();
        while (!events.isEmpty() && !events.peekFirst().plus(window).isAfter(now)) events.pollFirst();
        if (events.size() < max) return OptionalLong.empty();
        long millis = Duration.between(now, events.peekFirst().plus(window)).toMillis();
        return OptionalLong.of(Math.max(1, (millis + 999) / 1000));
    }

    public synchronized void failed(String username, String client) {
        byUser.computeIfAbsent(username, k -> new ArrayDeque<>()).addLast(clock.instant());
        byClient.computeIfAbsent(client, k -> new ArrayDeque<>()).addLast(clock.instant());
    }

    public synchronized void succeeded(String username) {
        byUser.remove(username);
    }
}
