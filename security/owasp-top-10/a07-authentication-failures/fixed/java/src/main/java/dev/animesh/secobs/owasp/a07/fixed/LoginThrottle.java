// Failed-login counters per submitted username (lockout) and per client address (throttle), and
// wrong second-factor codes per user over all of their sessions. A name whose latest failure has left the
// window is forgotten, so made-up names cannot fill the memory.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a07.fixed;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.OptionalLong;
import org.springframework.stereotype.Component;

@Component
public class LoginThrottle {
    static final int MAX_PER_USER = 5;
    static final Duration LOCKOUT = Duration.ofMinutes(15);
    static final int MAX_PER_CLIENT = 20;
    static final Duration CLIENT_WINDOW = Duration.ofMinutes(10);
    static final int MAX_MFA_PER_USER = 10;
    static final Duration MFA_WINDOW = Duration.ofHours(24);

    // When each name failed, the name with the latest failure last: expired names are at the front. Guarded by this.
    final Map<String, Deque<Instant>> byUser = new LinkedHashMap<>();
    final Map<String, Deque<Instant>> byClient = new LinkedHashMap<>();
    final Map<String, Deque<Instant>> wrongCodes = new LinkedHashMap<>();
    private final Clock clock;

    public LoginThrottle(Clock clock) {
        this.clock = clock;
    }

    /**
     * Seconds to wait, or empty: the login may go ahead and counts as a failure until it succeeds.
     * Counting before the (slow) hash keeps parallel guesses from all passing the same check.
     */
    public synchronized OptionalLong attempt(String username, String client) {
        OptionalLong wait = check(byUser, username, MAX_PER_USER, LOCKOUT);
        if (wait.isEmpty()) wait = check(byClient, client, MAX_PER_CLIENT, CLIENT_WINDOW);
        if (wait.isEmpty()) {                                           // a refused attempt leaves nothing behind
            add(byUser, username);
            add(byClient, client);
        }
        return wait;
    }

    /** Clears the username's failures and takes back this one attempt of the client, not its failures. */
    public synchronized void succeeded(String username, String client) {
        byUser.remove(username);
        Deque<Instant> attempts = byClient.get(client);
        if (attempts == null) return;
        attempts.pollLast();
        if (attempts.isEmpty()) byClient.remove(client);
    }

    /** Seconds until this user may try a code again, whatever session it comes from. */
    public synchronized OptionalLong codeRetryAfter(String username) {
        return check(wrongCodes, username, MAX_MFA_PER_USER, MFA_WINDOW);
    }

    public synchronized void wrongCode(String username) {
        add(wrongCodes, username);
    }

    /** Only a right code clears the wrong ones; a right password alone does not. */
    public synchronized void rightCode(String username) {
        wrongCodes.remove(username);
    }

    private void add(Map<String, Deque<Instant>> failures, String name) {
        Deque<Instant> events = failures.remove(name);                  // back in at the end
        if (events == null) events = new ArrayDeque<>();
        events.addLast(clock.instant());
        failures.put(name, events);
    }

    OptionalLong check(Map<String, Deque<Instant>> failures, String name, int max, Duration window) {
        Instant start = clock.instant().minus(window);
        Iterator<Deque<Instant>> oldest = failures.values().iterator();
        while (oldest.hasNext() && !oldest.next().peekLast().isAfter(start)) oldest.remove();
        Deque<Instant> events = failures.getOrDefault(name, new ArrayDeque<>());
        while (!events.isEmpty() && !events.peekFirst().isAfter(start)) events.pollFirst();
        if (events.isEmpty()) failures.remove(name);                    // possible behind the front after succeeded()
        if (events.size() < max) return OptionalLong.empty();
        long millis = Duration.between(start, events.peekFirst()).toMillis();
        return OptionalLong.of(Math.max(1, (millis + 999) / 1000));
    }
}
