/*
 * Keeps a valid database user: renew at 2/3 of the TTL; when max_ttl caps a renewal, switch to a new user
 * before the old one expires, then revoke the old one.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.dyndb;

import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class LeaseKeeper {

    private static final Logger LOG = LoggerFactory.getLogger(LeaseKeeper.class);
    private final OpenBaoClient bao;
    private final String role;
    private final long increment;
    private final LongSupplier clock;
    private final AtomicReference<Credentials> current = new AtomicReference<>();
    private volatile boolean capped;
    private int renewals;
    private int rotations;

    public LeaseKeeper(OpenBaoClient bao, String role, long increment, LongSupplier clock) {
        this.bao = bao;
        this.role = role;
        this.increment = increment;
        this.clock = clock;
        current.set(bao.issue(role));
        LOG.info("issued {}", current.get());
    }

    public Credentials current() {
        return current.get();
    }

    long nextActionAtMillis() {
        Credentials c = current.get();
        if (capped) {
            return c.expiresAtMillis() - (long) (0.2 * c.ttlSeconds() * 1000);
        }
        return c.obtainedAtMillis() + (long) (2.0 / 3.0 * c.ttlSeconds() * 1000);
    }

    public synchronized String tick() {
        if (clock.getAsLong() < nextActionAtMillis()) {
            return "wait";
        }
        Credentials c = current.get();
        if (capped) {
            current.set(bao.issue(role));
            capped = false;
            rotations++;
            bao.revoke(c);
            LOG.info("rotated {} -> {}", c.username(), current.get().username());
            return "rotated";
        }
        Credentials renewed = bao.renew(c, increment);
        renewals++;
        capped = renewed.ttlSeconds() < increment;
        current.set(renewed);
        LOG.info("renewed {}: asked {}s, got {}s", c.username(), increment, renewed.ttlSeconds());
        return capped ? "renewed-capped" : "renewed";
    }

    public void revoke() {
        bao.revoke(current.get());
        LOG.info("revoked {}", current.get().username());
    }

    public int renewals() {
        return renewals;
    }

    public int rotations() {
        return rotations;
    }
}
