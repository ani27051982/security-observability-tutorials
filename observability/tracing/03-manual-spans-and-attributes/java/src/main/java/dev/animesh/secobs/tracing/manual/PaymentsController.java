/*
 * POST /pay and POST /settle traced by hand: attributes, an event, a recorded exception, links between traces.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.manual;

import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanBuilder;
import io.opentelemetry.api.trace.SpanContext;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.context.Scope;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class PaymentsController {
    public record PayRequest(String card_number, long amount_cents, String currency, String email) {
    }

    static class GatewayTimeout extends RuntimeException {
        GatewayTimeout() {
            super("acquirer did not answer in 3000 ms");
        }
    }

    private final Tracer tracer;
    private final boolean debugBody;
    private final List<SpanContext> pending = new ArrayList<>();

    public PaymentsController(Tracer tracer, @Value("${payments.debug-body:false}") boolean debugBody) {
        this.tracer = tracer;
        this.debugBody = debugBody;
    }

    static String brand(String card) {
        return card.startsWith("4") ? "visa" : card.startsWith("5") ? "mastercard" : "other";
    }

    static double fraudScore(long cents, String email) {
        double score = Math.min(cents / 100_000.0, 0.9) + (email != null && email.endsWith(".test") ? 0.1 : 0.0);
        return Math.round(score * 100) / 100.0;
    }

    @GetMapping("/healthz")
    Map<String, String> healthz() {
        return Map.of("status", "ok");
    }

    @PostMapping("/pay")
    ResponseEntity<Map<String, Object>> pay(@RequestBody PayRequest req) {
        Span server = tracer.spanBuilder("POST /pay").setSpanKind(SpanKind.SERVER)
                .setAttribute("http.request.method", "POST").setAttribute("http.route", "/pay").startSpan();
        try (Scope ignored = server.makeCurrent()) {
            ResponseEntity<Map<String, Object>> res = authorize(req);
            int code = res.getStatusCode().value();
            server.setAttribute("http.response.status_code", code);
            if (code >= 500) {
                server.setStatus(StatusCode.ERROR);
            }
            return res;
        } finally {
            server.end();
        }
    }

    private ResponseEntity<Map<String, Object>> authorize(PayRequest req) {
        String card = req.card_number().replace(" ", "");
        Span span = tracer.spanBuilder("payment.authorize")
                .setAttribute("app.payment.amount_cents", req.amount_cents())
                .setAttribute("app.payment.currency", req.currency() == null ? "EUR" : req.currency())
                .setAttribute("app.card.brand", brand(card))
                .setAttribute("app.card.last4", card.substring(card.length() - 4)).startSpan();
        try (Scope ignored = span.makeCurrent()) {
            if (debugBody) {
                span.setAttribute("app.request.body", req.toString()); // the leak the redactor exists for
            }
            double score = fraudScore(req.amount_cents(), req.email());
            span.addEvent("fraud.checked", Attributes.builder().put("app.fraud.score", score)
                    .put("app.customer.email", String.valueOf(req.email())).build());
            if (score >= 0.8) {
                span.setAttribute("app.payment.outcome", "blocked");
                return ResponseEntity.status(402).body(Map.of("status", "blocked"));
            }
            Span client = tracer.spanBuilder("POST").setSpanKind(SpanKind.CLIENT)
                    .setAttribute("http.request.method", "POST").setAttribute("server.address", "acquirer.example")
                    .setAttribute("server.port", 443L).startSpan();
            try {
                if (card.endsWith("0005")) {
                    throw new GatewayTimeout();
                }
            } catch (GatewayTimeout e) {
                client.recordException(e);
                client.setStatus(StatusCode.ERROR, "gateway timeout");
                client.setAttribute("error.type", "GatewayTimeout");
                span.setStatus(StatusCode.ERROR, "authorization failed");
                span.setAttribute("app.payment.outcome", "error");
                return ResponseEntity.status(504).body(Map.of("status", "gateway timeout"));
            } finally {
                client.end();
            }
            span.setAttribute("app.payment.outcome", "authorized");
            synchronized (pending) {
                pending.add(span.getSpanContext());
            }
            return ResponseEntity.status(201).body(Map.of("status", "authorized", "auth", "auth-" + card.substring(card.length() - 4)));
        } finally {
            span.end();
        }
    }

    @PostMapping("/settle")
    Map<String, Object> settle() {
        List<SpanContext> batch;
        synchronized (pending) {
            batch = new ArrayList<>(pending);
            pending.clear();
        }
        SpanBuilder b = tracer.spanBuilder("settlement.batch").setNoParent().setSpanKind(SpanKind.CONSUMER)
                .setAttribute("app.settlement.count", batch.size());
        batch.forEach(ctx -> b.addLink(ctx, Attributes.builder().put("app.link.reason", "settles").build()));
        b.startSpan().end();
        return Map.of("settled", batch.size());
    }
}
