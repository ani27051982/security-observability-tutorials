// The bank transfer that a withdrawal triggers; slow on purpose, so a race has room to happen.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a06.fixed;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class PayoutProvider {
    /** The bank said no to this reference, for good. The only answer that gives the money back. */
    public static class PayoutRefused extends RuntimeException {
        public PayoutRefused(String reason) {
            super(reason);
        }
    }

    private final long delayMs;

    public PayoutProvider(@Value("${shop.payout-delay-ms:20}") long delayMs) {
        this.delayMs = delayMs;
    }

    /**
     * Returning means paid, {@link PayoutRefused} means never paid, any other exception means nobody knows.
     * {@code ref} is the idempotency key: the bank pays one ref at most once.
     */
    public void pay(String ref, String user, long amount) throws InterruptedException {
        Thread.sleep(delayMs);
    }
}
