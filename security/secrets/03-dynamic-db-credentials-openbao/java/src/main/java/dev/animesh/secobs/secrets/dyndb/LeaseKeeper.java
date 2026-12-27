/*
 * Keeps a valid database user: renew at 2/3 of the TTL; when max_ttl caps a renewal, switch to a new user
 * before the old one expires, then revoke the old one. OpenBao unreachable: try again, slower each time, while
 * the lease lives. The lease is gone (expired in an outage, revoked): ask for a new user, no retry revives it.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.dyndb;

import java.sql.SQLException;
import java.sql.SQLTransientConnectionException;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class LeaseKeeper {

    private static final Logger LOG = LoggerFactory.getLogger(LeaseKeeper.class);
    static final long MAX_BACKOFF_MILLIS = 30_000;
    private final OpenBaoClient bao;
    private final String role;
    private final long increment;
    private final LongSupplier clock;
    private final AtomicReference<Credentials> current = new AtomicReference<>();
    private volatile boolean capped;
    private int renewals;
    private int rotations;
    private long backoffMillis;         // 0 while OpenBao answers
    private long retryAtMillis;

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

    /** The user to open a connection with; never one whose lease has run out. */
    public Credentials live() throws SQLException {
        Credentials c = current.get();
        if (clock.getAsLong() >= c.expiresAtMillis()) {
            throw new SQLTransientConnectionException("the lease of " + c.username()
                    + " ran out and OpenBao has not issued a new user yet");
        }
        return c;
    }

    long nextActionAtMillis() {
        Credentials c = current.get();
        if (backoffMillis > 0) {
            return retryAtMillis;
        }
        if (capped) {
            return c.expiresAtMillis() - (long) (0.2 * c.ttlSeconds() * 1000);
        }
        return c.obtainedAtMillis() + (long) (2.0 / 3.0 * c.ttlSeconds() * 1000);
    }

    public synchronized String tick() {
        if (clock.getAsLong() < nextActionAtMillis()) {
            return "wait";
        }
        try {
            String action = renewOrReplace();
            backoffMillis = 0;
            return action;
        } catch (RuntimeException e) {
            backOff();
            throw e;
        }
    }

    /** 1, 2, 4 ... 30 seconds, minus up to half at random: many apps wait for the same OpenBao. */
    private void backOff() {
        backoffMillis = Math.min(MAX_BACKOFF_MILLIS, Math.max(1_000, 2 * backoffMillis));
        long now = clock.getAsLong();
        long expires = current.get().expiresAtMillis();
        retryAtMillis = now + ThreadLocalRandom.current().nextLong(backoffMillis / 2, backoffMillis + 1);
        if (now < expires) {            // do not sleep past the moment the user stops working
            retryAtMillis = Math.min(retryAtMillis, expires);
        }
    }

    private String renewOrReplace() {
        Credentials c = current.get();
        if (capped) {
            return replace("rotated");
        }
        if (clock.getAsLong() >= c.expiresAtMillis()) {
            return replace("reissued");         // gone: a renewal can only be refused
        }
        Credentials renewed;
        try {
            renewed = bao.renew(c, increment);
        } catch (OpenBaoClient.LeaseRefused e) {
            LOG.warn("OpenBao refused to renew {} ({}): asking for a new user", c.username(), e.getMessage());
            return replace("reissued");
        }
        renewals++;
        capped = renewed.ttlSeconds() < increment;
        current.set(renewed);
        LOG.info("renewed {}: asked {}s, got {}s", c.username(), increment, renewed.ttlSeconds());
        return capped ? "renewed-capped" : "renewed";
    }

    private String replace(String action) {
        Credentials old = current.get();
        current.set(bao.issue(role));           // if this fails, the old user stays current
        capped = false;
        rotations++;
        LOG.info("{} {} -> {}", action, old.username(), current.get().username());
        try {
            bao.revoke(old);
        } catch (RuntimeException e) {          // we have switched already; the old user ends with its lease
            LOG.warn("could not revoke {}: {}", old.username(), e.toString());
        }
        return action;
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
