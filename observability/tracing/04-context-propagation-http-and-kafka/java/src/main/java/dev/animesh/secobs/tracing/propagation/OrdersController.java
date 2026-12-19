/*
 * POST /orders (edge policy), POST /naive/orders (trusts the client's context), POST /payments/charge, and the consumer.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.propagation;

import io.opentelemetry.api.baggage.Baggage;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanBuilder;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.Scope;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.producer.Producer;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.springframework.core.env.Environment;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;

@RestController
public class OrdersController {
    static final String TOPIC = "orders.created";
    static final String TENANT = "app.tenant.id";

    private final Tracer tracer;
    private final Producer<String, String> producer;
    private final RestClient.Builder http;
    private final Environment env;

    public OrdersController(Tracer tracer, Producer<String, String> producer, RestClient.Builder http, Environment env) {
        this.tracer = tracer;
        this.producer = producer;
        this.http = http;
        this.env = env;
    }

    static Map<String, String> headers(HttpServletRequest req) {
        Map<String, String> out = new HashMap<>();
        Collections.list(req.getHeaderNames()).forEach(n -> out.put(n.toLowerCase(), req.getHeader(n)));
        return out;
    }

    String paymentsUrl() {
        return env.getProperty("payments.url", "http://127.0.0.1:" + env.getProperty("local.server.port", "8080"));
    }

    @GetMapping("/healthz")
    Map<String, String> healthz() {
        return Map.of("status", "ok");
    }

    @PostMapping("/orders")
    Map<String, Object> orders(HttpServletRequest req) {
        return place(req, false);
    }

    @PostMapping("/naive/orders")
    Map<String, Object> naiveOrders(HttpServletRequest req) {
        return place(req, true);
    }

    Map<String, Object> place(HttpServletRequest req, boolean trusted) {
        EdgePolicy.Inbound in = EdgePolicy.inbound(headers(req), trusted);
        Context parent = in.context();
        if (Baggage.fromContext(parent).getEntryValue(TENANT) == null) {
            String tenant = req.getHeader("x-authenticated-tenant");
            parent = parent.with(Baggage.fromContext(parent).toBuilder().put(TENANT, tenant == null ? "anonymous" : tenant).build());
        }
        SpanBuilder b = tracer.spanBuilder("POST /orders").setParent(parent).setSpanKind(SpanKind.SERVER)
                .setAttribute("http.request.method", "POST").setAttribute("http.route", "/orders");
        in.links().forEach(l -> b.addLink(l, EdgePolicy.LINK_ATTRIBUTES));
        Span server = b.startSpan();
        try (Scope ignoredParent = parent.makeCurrent(); Scope ignored = server.makeCurrent()) {
            String url = paymentsUrl() + "/payments/charge";
            Span client = tracer.spanBuilder("POST").setSpanKind(SpanKind.CLIENT)
                    .setAttribute("http.request.method", "POST").setAttribute("url.full", url).startSpan();
            Map<?, ?> charged;
            try (Scope ignoredClient = client.makeCurrent()) {
                RestClient.RequestBodySpec call = http.build().post().uri(url);
                EdgePolicy.outbound(url, Context.current()).forEach(call::header);
                charged = call.retrieve().body(Map.class);
            } finally {
                client.end();
            }
            Span publish = tracer.spanBuilder(TOPIC + " publish").setSpanKind(SpanKind.PRODUCER)
                    .setAttribute("messaging.system", "kafka").setAttribute("messaging.operation.type", "send")
                    .setAttribute("messaging.destination.name", TOPIC).startSpan();
            try (Scope ignoredPublish = publish.makeCurrent()) {
                ProducerRecord<String, String> record = new ProducerRecord<>(TOPIC, "order-1", "{\"order\":1}");
                TelemetryConfig.PROPAGATOR.inject(Context.current(), record.headers(), KafkaHeadersCarrier.SETTER);
                producer.send(record).get();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            } finally {
                publish.end();
            }
            return Map.of("trace_id", server.getSpanContext().getTraceId(),
                    "payments_saw_tenant", String.valueOf(charged.get("tenant")),
                    "sampled", server.getSpanContext().isSampled());
        } finally {
            server.end();
        }
    }

    @PostMapping("/payments/charge")
    Map<String, Object> charge(HttpServletRequest req) {
        Context parent = TelemetryConfig.PROPAGATOR.extract(Context.root(), headers(req), EdgePolicy.MAP_GETTER);
        Span span = tracer.spanBuilder("POST /payments/charge").setParent(parent).setSpanKind(SpanKind.SERVER).startSpan();
        span.end();
        return Map.of("tenant", String.valueOf(Baggage.fromContext(parent).getEntryValue(TENANT)));
    }

    /** Process one orders.created record inside a CONSUMER span continued from its headers. */
    public Map<String, String> consume(ConsumerRecord<String, String> record) {
        Context parent = TelemetryConfig.PROPAGATOR.extract(Context.root(), record.headers(), KafkaHeadersCarrier.GETTER);
        Span span = tracer.spanBuilder(record.topic() + " process").setParent(parent).setSpanKind(SpanKind.CONSUMER)
                .setAttribute("messaging.system", "kafka").setAttribute("messaging.operation.type", "process")
                .setAttribute("messaging.destination.name", record.topic()).startSpan();
        span.end();
        return Map.of("trace_id", span.getSpanContext().getTraceId(),
                "tenant", String.valueOf(Baggage.fromContext(parent).getEntryValue(TENANT)));
    }
}
