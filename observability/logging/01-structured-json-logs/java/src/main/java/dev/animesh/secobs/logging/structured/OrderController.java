/*
 * Logs events with fields (SLF4J 2 key-value pairs), never values pasted into a sentence.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.structured;

import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
class OrderController {

    private static final Logger log = LoggerFactory.getLogger("orders");
    private final AtomicLong ids = new AtomicLong();

    record Order(String sku, int qty, String customer) {
    }

    @GetMapping("/healthz")
    Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @PostMapping("/orders")
    @ResponseStatus(HttpStatus.CREATED)
    Map<String, String> create(@RequestBody Order order) {
        String orderId = "o-" + ids.incrementAndGet();
        log.atInfo()
                .addKeyValue("order_id", orderId)
                .addKeyValue("sku", order.sku())
                .addKeyValue("qty", order.qty())
                .addKeyValue("customer", order.customer())
                .log("order.created");
        return Map.of("order_id", orderId);
    }

    @GetMapping("/orders/{orderId}/fail")
    Map<String, String> fail(@PathVariable String orderId) {
        throw new IllegalStateException("payment provider timed out for " + orderId);
    }
}
