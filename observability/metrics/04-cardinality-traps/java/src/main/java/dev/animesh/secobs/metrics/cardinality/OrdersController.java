/*
 * Counts order lookups per tenant (bounded by MetricsConfig). The user id is deliberately not a tag: it is
 * unbounded, and belongs in logs and traces.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.cardinality;

import java.util.Map;

import io.micrometer.core.instrument.MeterRegistry;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@RestController
class OrdersController {

    private final MeterRegistry registry;

    OrdersController(MeterRegistry registry) {
        this.registry = registry;
    }

    @GetMapping("/users/{userId}/orders/{orderId}")
    Map<String, String> order(@PathVariable String userId, @PathVariable String orderId,
            @RequestHeader(name = "x-tenant", defaultValue = "none") String tenant) {
        registry.counter("orders.lookups", "tenant", tenant).increment();
        return Map.of("user_id", userId, "order_id", orderId);
    }
}
