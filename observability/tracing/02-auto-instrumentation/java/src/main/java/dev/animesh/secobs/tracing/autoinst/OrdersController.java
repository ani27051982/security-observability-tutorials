/*
 * GET /orders/{id} calls GET /inventory/{sku} over HTTP with RestClient (same process here, another service in production).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.autoinst;

import java.util.Map;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class OrdersController {
    static final Map<String, Integer> STOCK = Map.of("A1", 12, "B2", 0);
    static final Map<Integer, String> ORDERS = Map.of(7, "A1", 8, "B2");

    private final RestClient.Builder http;
    private final Environment env;

    public OrdersController(RestClient.Builder http, Environment env) {
        this.http = http;
        this.env = env;
    }

    /** inventory.url, or this server itself once it knows its port. */
    String inventoryUrl() {
        return env.getProperty("inventory.url", "http://127.0.0.1:" + env.getProperty("local.server.port", "8080"));
    }

    @GetMapping("/healthz")
    Map<String, String> healthz() {
        return Map.of("status", "ok");
    }

    @GetMapping("/inventory/{sku}")
    Map<String, Object> inventory(@PathVariable String sku) {
        Integer available = STOCK.get(sku);
        if (available == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown sku");
        }
        return Map.of("sku", sku, "available", available);
    }

    @GetMapping("/orders/{id}")
    Map<String, Object> order(@PathVariable int id) {
        String sku = ORDERS.get(id);
        if (sku == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown order");
        }
        Map<?, ?> stock = http.baseUrl(inventoryUrl()).build().get().uri("/inventory/{sku}", sku)
                .retrieve().body(Map.class);
        int available = ((Number) stock.get("available")).intValue();
        return Map.of("order", id, "sku", sku, "in_stock", available > 0);
    }
}
