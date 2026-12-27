// Security events through SLF4J key-value pairs, rendered as ECS JSON by Spring Boot's structured logging.
// Fixed vocabulary (OWASP Logging Vocabulary), attacker text truncated, no secrets, a brute-force detector.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a09.fixed;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.event.Level;
import org.springframework.stereotype.Component;

@Component
public class SecurityEvents {
    static final int MAX_FIELD = 128;
    static final int THRESHOLD = 10;
    static final long WINDOW_SECONDS = 60;
    private static final Logger log = LoggerFactory.getLogger("security");

    final Map<String, Deque<Instant>> failures = new ConcurrentHashMap<>();
    private final Clock clock;

    public SecurityEvents(Clock clock) {
        this.clock = clock;
    }

    static String clean(String value) {
        return value.length() > MAX_FIELD ? value.substring(0, MAX_FIELD) + "...(truncated)" : value;
    }

    public void emit(Level level, String event, String requestId, Map<String, Object> fields) {
        var builder = log.atLevel(level).addKeyValue("event.action", event).addKeyValue("request_id", requestId);
        for (var f : fields.entrySet()) {
            builder = builder.addKeyValue(f.getKey(), f.getValue() instanceof String s ? clean(s) : f.getValue());
        }
        builder.log(event);                                    // the message is a constant, never attacker text
    }

    /** {@code known}: the account exists. A made-up name is an event too, but it gets no counter: the attacker chooses it. */
    public synchronized void loginFailed(String requestId, String user, String ip, boolean known) {
        emit(Level.WARN, "authn_login_fail", requestId, Map.of("user", user, "source_ip", ip));
        if (!known) return;
        Deque<Instant> window = failures.computeIfAbsent(user, k -> new ArrayDeque<>());
        Instant now = clock.instant();
        window.addLast(now);
        while (!window.peekFirst().plusSeconds(WINDOW_SECONDS).isAfter(now)) window.pollFirst();
        if (window.size() == THRESHOLD) {
            Map<String, Object> f = new LinkedHashMap<>();
            f.put("user", user);
            f.put("source_ip", ip);
            f.put("failures", THRESHOLD);
            emit(Level.ERROR, "authn_brute_force_suspected", requestId, f);
        }
    }

    /** The account is gone, and its counter with it. */
    public synchronized void forget(String user) {
        failures.remove(user);
    }

    public synchronized void loginSucceeded(String requestId, String user, String ip) {
        Deque<Instant> recent = failures.remove(user);
        if (recent == null) {
            emit(Level.INFO, "authn_login_success", requestId, Map.of("user", user, "source_ip", ip));
        } else {
            emit(Level.WARN, "authn_login_successafterfail", requestId,
                    Map.of("user", user, "source_ip", ip, "previous_failures", recent.size()));
        }
    }
}
