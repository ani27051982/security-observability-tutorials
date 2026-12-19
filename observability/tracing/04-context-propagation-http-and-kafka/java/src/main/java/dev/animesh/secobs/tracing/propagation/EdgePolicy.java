/*
 * Where incoming context stops being trusted: at the edge start a new trace (link the caller's) and drop baggage;
 * on the way out send baggage only to internal hosts.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.propagation;

import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanContext;
import io.opentelemetry.api.trace.propagation.W3CTraceContextPropagator;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.propagation.TextMapGetter;
import java.net.URI;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public final class EdgePolicy {
    public record Inbound(Context context, List<SpanContext> links) {
    }

    static final TextMapGetter<Map<String, String>> MAP_GETTER = new TextMapGetter<>() {
        @Override
        public Iterable<String> keys(Map<String, String> carrier) {
            return carrier.keySet();
        }

        @Override
        public String get(Map<String, String> carrier, String key) {
            return carrier == null ? null : carrier.get(key.toLowerCase());
        }
    };

    static final Attributes LINK_ATTRIBUTES = Attributes.builder().put("app.link.reason", "untrusted-inbound").build();

    private EdgePolicy() {
    }

    /** headers must have lower-case names. */
    public static Inbound inbound(Map<String, String> headers, boolean trusted) {
        if (trusted) {
            return new Inbound(TelemetryConfig.PROPAGATOR.extract(Context.root(), headers, MAP_GETTER), List.of());
        }
        SpanContext remote = Span.fromContext(W3CTraceContextPropagator.getInstance()
                .extract(Context.root(), headers, MAP_GETTER)).getSpanContext();
        return new Inbound(Context.root(), remote.isValid() ? List.of(remote) : List.of());
    }

    public static boolean isInternal(String url) {
        String host = URI.create(url).getHost();
        return host != null && (host.equals("127.0.0.1") || host.equals("localhost")
                || host.endsWith(".internal") || host.endsWith(".svc.cluster.local"));
    }

    public static Map<String, String> outbound(String url, Context context) {
        Map<String, String> headers = new HashMap<>();
        var propagator = isInternal(url) ? TelemetryConfig.PROPAGATOR : W3CTraceContextPropagator.getInstance();
        propagator.inject(context, headers, (c, k, v) -> c.put(k, v));
        return headers;
    }
}
