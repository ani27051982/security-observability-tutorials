/*
 * The same instruments as the Python OpenTelemetry version, with the Micrometer API: a counter, a gauge for the
 * queue, a gauge for in-flight orders, a byte counter. Spring Boot adds http.server.requests itself.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.otel;

import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
class CheckoutController {

    static final int QUEUE_CAPACITY = 100;

    private final Counter placed;
    private final Counter network;
    private final AtomicInteger inFlight = new AtomicInteger();
    private final AtomicInteger queue = new AtomicInteger();

    CheckoutController(MeterRegistry registry) {
        placed = Counter.builder("orders.placed").description("Orders placed").tag("payment.method", "card")
                .register(registry);
        network = Counter.builder("network.io").baseUnit("bytes").description("Bytes received").register(registry);
        Gauge.builder("orders.in_flight", inFlight, AtomicInteger::get).register(registry);
        Gauge.builder("queue.utilization", queue, q -> q.get() / (double) QUEUE_CAPACITY).register(registry);
    }

    @PostMapping("/checkout")
    Map<String, Boolean> checkout(@RequestParam(defaultValue = "1") int items, @RequestBody(required = false) String body) {
        inFlight.incrementAndGet();
        network.increment((body == null ? 0 : body.length()) + 200);
        queue.updateAndGet(q -> Math.min(QUEUE_CAPACITY, q + items));
        placed.increment();
        inFlight.decrementAndGet();
        return Map.of("placed", true);
    }
}
