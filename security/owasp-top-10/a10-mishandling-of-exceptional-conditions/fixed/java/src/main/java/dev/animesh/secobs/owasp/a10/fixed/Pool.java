// A fixed number of renderer slots (think database connections); no waiting. Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a10.fixed;

import java.util.concurrent.Semaphore;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
public class Pool {
    static final int SIZE = 5;
    private final Semaphore slots = new Semaphore(SIZE);

    public void acquire() {
        if (!slots.tryAcquire()) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "renderer pool exhausted");
    }

    public void release() {
        slots.release();
    }

    public int inUse() {
        return SIZE - slots.availablePermits();
    }
}
