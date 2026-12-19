/*
 * POST /checkout, instrumented by hand: a SERVER span with INTERNAL and CLIENT children (Java twin of shop.py).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.concepts;

import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.context.Scope;
import java.util.List;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class CheckoutController {
    static final String PAYMENTS_HOST = "payments.internal";
    static final long PAYMENTS_PORT = 8443;

    public record Item(String sku, long cents) {
    }

    public record Order(List<Item> items, String card) {
    }

    private final Tracer tracer;

    public CheckoutController(Tracer tracer) {
        this.tracer = tracer;
    }

    /** The simulated payments API: a card ending in 0002 is declined, 0119 hits an outage. */
    static int paymentStatus(String card) {
        if (card.endsWith("0002")) {
            return 402;
        }
        return card.endsWith("0119") ? 503 : 201;
    }

    @GetMapping("/healthz")
    Map<String, String> healthz() {
        return Map.of("status", "ok");
    }

    @PostMapping("/checkout")
    ResponseEntity<Map<String, Object>> checkout(@RequestBody Order order) {
        Span server = tracer.spanBuilder("POST /checkout").setSpanKind(SpanKind.SERVER)
                .setAttribute("http.request.method", "POST").setAttribute("http.route", "/checkout")
                .setAttribute("url.path", "/checkout").setAttribute("url.scheme", "http").startSpan();
        try (Scope ignored = server.makeCurrent()) {
            ResponseEntity<Map<String, Object>> response = handle(order);
            int code = response.getStatusCode().value();
            server.setAttribute("http.response.status_code", code);
            server.setStatus(HttpStatusRule.statusFor(SpanKind.SERVER, code));
            return response;
        } finally {
            server.end();
        }
    }

    private ResponseEntity<Map<String, Object>> handle(Order order) {
        if (order.items() == null || order.items().isEmpty()) {
            return ResponseEntity.status(400).body(Map.of("error", "no items"));
        }
        tracer.spanBuilder("inventory.reserve").setAttribute("app.items.count", order.items().size()).startSpan().end();
        tracer.spanBuilder("SELECT orders").setSpanKind(SpanKind.CLIENT)
                .setAttribute("db.system.name", "postgresql").setAttribute("db.namespace", "shop")
                .setAttribute("db.operation.name", "SELECT").setAttribute("db.collection.name", "orders")
                .setAttribute("db.query.text", "SELECT id FROM orders WHERE customer_id = $1").startSpan().end();
        long cents = order.items().stream().mapToLong(Item::cents).sum();
        int paid = charge(order.card() == null ? "" : order.card(), cents);
        if (paid == 201) {
            return ResponseEntity.status(201).body(Map.of("status", "paid", "cents", cents));
        }
        if (paid == 402) {
            return ResponseEntity.status(402).body(Map.of("error", "card declined"));
        }
        return ResponseEntity.status(502).body(Map.of("error", "payments unavailable"));
    }

    private int charge(String card, long cents) {
        Span client = tracer.spanBuilder("POST").setSpanKind(SpanKind.CLIENT)
                .setAttribute("http.request.method", "POST").setAttribute("server.address", PAYMENTS_HOST)
                .setAttribute("server.port", PAYMENTS_PORT)
                .setAttribute("url.full", "https://" + PAYMENTS_HOST + ":" + PAYMENTS_PORT + "/v1/charges")
                .setAttribute("app.payment.amount_cents", cents).startSpan();
        try {
            int code = paymentStatus(card);
            client.setAttribute("http.response.status_code", code);
            client.setStatus(HttpStatusRule.statusFor(SpanKind.CLIENT, code));
            return code;
        } finally {
            client.end();
        }
    }
}
