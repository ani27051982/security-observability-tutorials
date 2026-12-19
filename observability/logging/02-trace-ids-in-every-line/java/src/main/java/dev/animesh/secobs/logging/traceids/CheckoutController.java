/*
 * POST /checkout calls payments with traceparent injected, then runs a fraud check on a thread pool.
 * ?pool=naive submits to a plain executor: the OpenTelemetry context and the MDC are thread-locals and stay
 * behind, so the fraud check starts an orphan trace and logs without request_id. The default wraps the task
 * so both travel with it.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.traceids;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.Scope;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.core.env.Environment;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;

import jakarta.annotation.PreDestroy;

@RestController
class CheckoutController {

    private static final Logger log = LoggerFactory.getLogger("shop");

    private final OpenTelemetry openTelemetry;
    private final Tracer tracer;
    private final Environment env;
    private final ExecutorService pool = Executors.newFixedThreadPool(2);

    CheckoutController(OpenTelemetry openTelemetry, Tracer tracer, Environment env) {
        this.openTelemetry = openTelemetry;
        this.tracer = tracer;
        this.env = env;
    }

    /** The fix: carry the current OpenTelemetry context and a copy of the MDC into the task. */
    static Runnable propagating(Runnable task) {
        Map<String, String> mdc = MDC.getCopyOfContextMap();
        Runnable withContext = Context.current().wrap(task);
        return () -> {
            Map<String, String> previous = MDC.getCopyOfContextMap();
            MDC.setContextMap(mdc == null ? Map.of() : mdc);
            try {
                withContext.run();
            } finally {
                MDC.setContextMap(previous == null ? Map.of() : previous);
            }
        };
    }

    @GetMapping("/healthz")
    Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @PostMapping("/checkout")
    Map<String, String> checkout(@RequestParam(defaultValue = "o-1") String orderId,
            @RequestParam(defaultValue = "copy") String pool) throws InterruptedException, ExecutionException {
        log.atInfo().addKeyValue("order_id", orderId).log("checkout.started");
        String payment = charge(orderId);
        Runnable fraud = () -> fraudCheck(orderId);
        Future<?> done = this.pool.submit("naive".equals(pool) ? fraud : propagating(fraud));
        done.get();
        log.atInfo().addKeyValue("order_id", orderId).addKeyValue("payment", payment).log("checkout.completed");
        return Map.of("order_id", orderId, "payment", payment, "fraud", "ok");
    }

    @PostMapping("/payments/charge")
    Map<String, String> paymentsCharge(@RequestParam String orderId) {
        log.atInfo().addKeyValue("order_id", orderId).addKeyValue("amount_cents", 4999).log("payment.charged");
        return Map.of("status", "charged");
    }

    private String charge(String orderId) {
        Span client = tracer.spanBuilder("POST /payments/charge").setSpanKind(SpanKind.CLIENT).startSpan();
        try (Scope ignored = client.makeCurrent()) {
            Map<String, String> headers = new HashMap<>();
            openTelemetry.getPropagators().getTextMapPropagator().inject(Context.current(), headers, Map::put);
            String base = env.getProperty("payments.url", "http://127.0.0.1:" + env.getProperty("local.server.port"));
            Map<?, ?> reply = RestClient.create(base).post().uri("/payments/charge?orderId={id}", orderId)
                    .headers(h -> headers.forEach(h::set)).retrieve().body(Map.class);
            return String.valueOf(reply.get("status"));
        } finally {
            client.end();
        }
    }

    private void fraudCheck(String orderId) {
        Span span = tracer.spanBuilder("fraud.check").startSpan();
        try (Scope ignored = span.makeCurrent()) {
            log.atInfo().addKeyValue("order_id", orderId).addKeyValue("verdict", "ok").log("fraud.checked");
        } finally {
            span.end();
        }
    }

    @PreDestroy
    void shutdown() {
        pool.shutdownNow();
    }
}
