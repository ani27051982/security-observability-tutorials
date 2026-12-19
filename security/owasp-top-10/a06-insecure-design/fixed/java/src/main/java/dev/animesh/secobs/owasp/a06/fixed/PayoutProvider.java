// The bank transfer that a withdrawal triggers; slow on purpose, so a race has room to happen.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a06.fixed;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class PayoutProvider {
    private final long delayMs;

    public PayoutProvider(@Value("${shop.payout-delay-ms:20}") long delayMs) {
        this.delayMs = delayMs;
    }

    public void pay(String user, long amount) throws InterruptedException {
        Thread.sleep(delayMs);
    }
}
