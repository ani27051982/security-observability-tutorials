/*
 * A bounded pool with USE metrics: db.pool.connections.active / .max (utilization), .pending (saturation),
 * .timeout (errors). Micrometer exports them as db_pool_connections_active, ..._timeout_total: the same
 * names as the Python version.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.red;

import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class ConnectionPool {

    public static class PoolTimeoutException extends RuntimeException {
        PoolTimeoutException(String message) {
            super(message);
        }
    }

    private final Semaphore slots;
    private final long timeoutMillis;
    final AtomicInteger active = new AtomicInteger();
    final AtomicInteger pending = new AtomicInteger();
    final Counter timeouts;

    public ConnectionPool(MeterRegistry registry, @Value("${pool.size:4}") int size,
            @Value("${pool.timeout-ms:500}") long timeoutMillis) {
        this.slots = new Semaphore(size);
        this.timeoutMillis = timeoutMillis;
        Gauge.builder("db.pool.connections.active", active, AtomicInteger::get).register(registry);
        Gauge.builder("db.pool.connections.pending", pending, AtomicInteger::get).register(registry);
        Gauge.builder("db.pool.connections.max", () -> size).register(registry);
        this.timeouts = Counter.builder("db.pool.connections.timeout").register(registry);
    }

    public void withConnection(Runnable work) throws InterruptedException {
        pending.incrementAndGet();
        boolean acquired;
        try {
            acquired = slots.tryAcquire(timeoutMillis, TimeUnit.MILLISECONDS);
        } finally {
            pending.decrementAndGet();
        }
        if (!acquired) {
            timeouts.increment();
            throw new PoolTimeoutException("no connection within " + timeoutMillis + " ms");
        }
        active.incrementAndGet();
        try {
            work.run();
        } finally {
            active.decrementAndGet();
            slots.release();
        }
    }

    Semaphore slots() {
        return slots;
    }
}
