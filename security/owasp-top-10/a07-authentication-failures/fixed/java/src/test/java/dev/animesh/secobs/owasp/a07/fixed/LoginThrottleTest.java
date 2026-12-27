// The counters forget what has expired: made-up names cannot fill the memory, and no answer changes because of it.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a07.fixed;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;

class LoginThrottleTest {
    private final TestSupport.MutableClock clock = new TestSupport.MutableClock();
    private final LoginThrottle throttle = new LoginThrottle(clock);

    @Test
    void madeUpNamesDoNotFillTheMemory() {
        for (int i = 0; i < 60; i++) throttle.attempt("no-such-user-" + i, "192.0.2.1");
        assertThat(throttle.byUser).hasSize(20);                         // a refused attempt leaves nothing behind
        for (int i = 0; i < 100; i++) throttle.wrongCode("user" + i);
        clock.now = clock.now.plus(LoginThrottle.LOCKOUT);
        assertThat(throttle.attempt("alice", "192.0.2.7")).isEmpty();
        assertThat(throttle.byUser).containsOnlyKeys("alice");
        assertThat(throttle.byClient).containsOnlyKeys("192.0.2.7");
        throttle.succeeded("alice", "192.0.2.7");
        assertThat(throttle.byUser).isEmpty();
        assertThat(throttle.byClient).isEmpty();
        assertThat(throttle.wrongCodes).hasSize(100);
        clock.now = clock.now.plus(LoginThrottle.MFA_WINDOW);
        assertThat(throttle.codeRetryAfter("alice")).isEmpty();
        assertThat(throttle.wrongCodes).isEmpty();
    }

    /** A right password takes the client's latest attempt back, so its latest failure can be older than its neighbour's. */
    @Test
    void aClientWhoseLastAttemptWasTakenBackExpiresToo() {
        throttle.attempt("eve", "ours");
        clock.now = clock.now.plusSeconds(50);
        throttle.attempt("mallory", "other");
        clock.now = clock.now.plusSeconds(50);
        throttle.attempt("alice", "ours");
        throttle.succeeded("alice", "ours");
        for (int i = 0; i < 20; i++) throttle.attempt("user" + i, "third");
        clock.now = clock.now.plusSeconds(505);                          // our failure is out of the window, the other one is not
        assertThat(throttle.attempt("x", "third")).isPresent();
        throttle.check(throttle.byClient, "ours", LoginThrottle.MAX_PER_CLIENT, LoginThrottle.CLIENT_WINDOW);
        assertThat(throttle.byClient).containsOnlyKeys("other", "third");
        clock.now = clock.now.plusSeconds(50);
        assertThat(throttle.attempt("carol", "fourth")).isEmpty();
        assertThat(throttle.byClient).containsOnlyKeys("third", "fourth");
    }

    record Failure(String user, String client, Instant at) {}

    /** 20,000 random attempts, compared with counters that never forget anything. */
    @Test
    void forgettingChangesNoAnswer() {
        List<Failure> byUser = new ArrayList<>(), byClient = new ArrayList<>();
        Random random = new Random(7);
        int[] steps = {0, 1, 5, 30, 60, 240};
        int refused = 0;
        for (int i = 0; i < 20_000; i++) {
            clock.now = clock.now.plusSeconds(steps[random.nextInt(steps.length)]);
            Failure f = new Failure("user" + random.nextInt(6), "192.0.2." + random.nextInt(2), clock.now);
            Instant lockout = clock.now.minus(LoginThrottle.LOCKOUT), window = clock.now.minus(LoginThrottle.CLIENT_WINDOW);
            byUser.removeIf(x -> x.at.isBefore(clock.now.minus(Duration.ofHours(1))));
            byClient.removeIf(x -> x.at.isBefore(clock.now.minus(Duration.ofHours(1))));
            boolean locked = byUser.stream().filter(x -> x.user.equals(f.user) && x.at.isAfter(lockout)).count() >= 5
                    || byClient.stream().filter(x -> x.client.equals(f.client) && x.at.isAfter(window)).count() >= 20;
            assertThat(throttle.attempt(f.user, f.client).isPresent()).as("attempt %d", i).isEqualTo(locked);
            if (locked) {
                refused++;
            } else if (random.nextInt(20) == 0) {
                throttle.succeeded(f.user, f.client);
                byUser.removeIf(x -> x.user.equals(f.user));
            } else {
                byUser.add(f);
                byClient.add(f);
            }
        }
        assertThat(refused).isBetween(1_000, 19_000);
    }
}
