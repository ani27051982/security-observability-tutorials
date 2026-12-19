/*
 * A seeded workload (1% errors, 2% slow) emitted as real spans with explicit timestamps, and seeded trace ids.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.sampling;

import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.context.Context;
import io.opentelemetry.sdk.trace.IdGenerator;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import java.util.concurrent.TimeUnit;

public final class Workload {
    public record Request(int index, String kind, int durationMs) {
    }

    static final long BASE_NS = 1_800_000_000_000_000_000L;

    private Workload() {
    }

    public static List<Request> generate(int n, long seed) {
        Random rng = new Random(seed);
        List<Request> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            double r = rng.nextDouble();
            String kind = r < 0.01 ? "error" : r < 0.03 ? "slow" : "ok";
            int duration = kind.equals("slow") ? 600 + rng.nextInt(1401) : 20 + rng.nextInt(101);
            out.add(new Request(i, kind, duration));
        }
        return out;
    }

    /** Seeded ids for reproducible tests; production ids must come from a secure random source. */
    public static IdGenerator seededIds(long seed) {
        Random rng = new Random(seed);
        return new IdGenerator() {
            @Override
            public String generateSpanId() {
                return HexFormat.of().toHexDigits(rng.nextLong() | 1L);
            }

            @Override
            public String generateTraceId() {
                return HexFormat.of().toHexDigits(rng.nextLong()) + HexFormat.of().toHexDigits(rng.nextLong() | 1L);
            }
        };
    }

    public static void emit(Tracer tracer, Request req, Context parent) {
        long start = BASE_NS + req.index() * 1_000_000L;
        long end = start + req.durationMs() * 1_000_000L;
        Span root = tracer.spanBuilder("GET /checkout").setParent(parent).setSpanKind(SpanKind.SERVER)
                .setStartTimestamp(start, TimeUnit.NANOSECONDS)
                .setAttribute("http.route", "/checkout").setAttribute("app.request.kind", req.kind()).startSpan();
        Context ctx = parent.with(root);
        tracer.spanBuilder("SELECT orders").setParent(ctx).setSpanKind(SpanKind.CLIENT)
                .setStartTimestamp(start + 1_000_000, TimeUnit.NANOSECONDS).startSpan()
                .end(start + 5_000_000, TimeUnit.NANOSECONDS);
        Span pay = tracer.spanBuilder("POST payments").setParent(ctx).setSpanKind(SpanKind.CLIENT)
                .setStartTimestamp(start + 6_000_000, TimeUnit.NANOSECONDS).startSpan();
        if (req.kind().equals("error")) {
            pay.setStatus(StatusCode.ERROR, "payments returned 503");
            root.setStatus(StatusCode.ERROR);
        }
        pay.end(end - 1_000_000, TimeUnit.NANOSECONDS);
        root.end(end, TimeUnit.NANOSECONDS);
    }
}
