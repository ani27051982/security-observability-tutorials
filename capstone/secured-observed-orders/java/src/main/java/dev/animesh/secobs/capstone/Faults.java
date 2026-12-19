/*
 * Fault injection: a share of order requests fails with 503 and every one can be slowed.
 * Deterministic: with error_rate 0.2 exactly every fifth request fails.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationRegistry;
import io.micrometer.tracing.Span;
import io.micrometer.tracing.Tracer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Map;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

@Component
public class Faults implements HandlerInterceptor {

    private double errorRate;
    private int latencyMs;
    private long n;
    private final ObservationRegistry observations;
    private final ObjectProvider<Tracer> tracer;

    public Faults(ObservationRegistry observations, ObjectProvider<Tracer> tracer) {
        this.observations = observations;
        this.tracer = tracer;
    }

    public synchronized Map<String, Object> set(double errorRate, int latencyMs) {
        this.errorRate = errorRate;
        this.latencyMs = latencyMs;
        this.n = 0;
        return state();
    }

    public synchronized Map<String, Object> state() {
        return Map.of("error_rate", errorRate, "latency_ms", latencyMs);
    }

    synchronized boolean nextFails() {
        n++;
        return Math.floor(n * errorRate) > Math.floor((n - 1) * errorRate);
    }

    @Override
    public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object handler) throws Exception {
        int latency;
        synchronized (this) {
            latency = latencyMs;
        }
        if (latency > 0) {
            Observation.createNotStarted("fault.latency", observations)
                    .lowCardinalityKeyValue("fault.latency_ms", String.valueOf(latency))
                    .observeChecked(() -> Thread.sleep(latency));
        }
        if (nextFails()) {
            Tracer t = tracer.getIfAvailable();
            Span span = t == null ? null : t.currentSpan();
            if (span != null) {
                span.event("fault.injected");
            }
            throw new OrdersController.Refused(503, "service unavailable (injected fault)");
        }
        return true;
    }
}
