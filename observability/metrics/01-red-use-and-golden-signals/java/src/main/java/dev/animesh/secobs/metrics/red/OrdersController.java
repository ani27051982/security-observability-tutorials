/*
 * The same endpoints as the Python app: a slow successful path through the pool and a fast failing one.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.red;

import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
class OrdersController {

    private final ConnectionPool pool;
    private final long workMillis;

    OrdersController(ConnectionPool pool, @Value("${work.ms:20}") long workMillis) {
        this.pool = pool;
        this.workMillis = workMillis;
    }

    @GetMapping("/orders")
    Map<String, List<String>> list() {
        return Map.of("orders", List.of());
    }

    @GetMapping("/orders/{orderId}")
    Map<String, String> get(@PathVariable String orderId) throws InterruptedException {
        pool.withConnection(() -> sleep(workMillis));
        return Map.of("order_id", orderId);
    }

    @PostMapping("/orders/{orderId}/pay")
    Map<String, Object> pay(@PathVariable String orderId, @RequestParam(defaultValue = "false") boolean fail,
            @RequestParam(defaultValue = "false") boolean crash) {
        if (crash) {
            throw new IllegalStateException("payment client crashed"); // nobody handles it: Micrometer still counts a 500
        }
        if (fail) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "payment provider error");
        }
        return Map.of("order_id", orderId, "paid", true);
    }

    @ExceptionHandler(ConnectionPool.PoolTimeoutException.class)
    ResponseEntity<Map<String, String>> exhausted() {
        return ResponseEntity.status(503).body(Map.of("error", "pool exhausted"));
    }

    static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
