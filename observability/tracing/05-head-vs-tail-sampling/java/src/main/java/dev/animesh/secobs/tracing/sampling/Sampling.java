/*
 * Head samplers (decided at the root, in the SDK) and a model of the Collector's tail_sampling policies.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.sampling;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.context.Context;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.data.SpanData;
import io.opentelemetry.sdk.trace.export.SimpleSpanProcessor;
import io.opentelemetry.sdk.trace.samplers.Sampler;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.stream.Collectors;

public final class Sampling {
    static final AttributeKey<String> KIND = AttributeKey.stringKey("app.request.kind");

    public record TailPolicy(boolean errors, long latencyMs, double baselinePercent) {
        public static TailPolicy standard() {
            return new TailPolicy(true, 500, 5.0);
        }
    }

    private Sampling() {
    }

    public static Sampler head(double ratio) {
        return Sampler.parentBased(Sampler.traceIdRatioBased(ratio));
    }

    /** Re-apply the ratio when the remote caller says "sampled", instead of obeying it. */
    public static Sampler edge(double ratio) {
        return Sampler.parentBasedBuilder(Sampler.traceIdRatioBased(ratio))
                .setRemoteParentSampled(Sampler.traceIdRatioBased(ratio)).build();
    }

    public static List<SpanData> run(List<Workload.Request> requests, Sampler sampler, long seed,
                                     Function<Workload.Request, Context> parent) {
        InMemorySpanExporter exporter = InMemorySpanExporter.create();
        SdkTracerProvider provider = SdkTracerProvider.builder().setSampler(sampler)
                .setIdGenerator(Workload.seededIds(seed)).addSpanProcessor(SimpleSpanProcessor.create(exporter)).build();
        var tracer = provider.get("dev.animesh.secobs.tracing.sampling");
        for (Workload.Request r : requests) {
            Workload.emit(tracer, r, parent.apply(r));
        }
        List<SpanData> spans = exporter.getFinishedSpanItems();
        provider.close();
        return spans;
    }

    public static Map<String, List<SpanData>> byTrace(List<SpanData> spans) {
        return spans.stream().collect(Collectors.groupingBy(SpanData::getTraceId, LinkedHashMap::new, Collectors.toList()));
    }

    public static Map<String, Long> kindsKept(List<SpanData> spans) {
        return spans.stream().filter(s -> !s.getParentSpanContext().isValid() || s.getParentSpanContext().isRemote())
                .collect(Collectors.groupingBy(s -> s.getAttributes().get(KIND), TreeMap::new, Collectors.counting()));
    }

    static double hashPercent(String traceId) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(HexFormat.of().parseHex(traceId));
            long top = ByteBuffer.wrap(digest, 0, 8).getLong() >>> 11;  // 53 bits, exact in a double
            return top / Math.pow(2, 53) * 100;
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The first policy that keeps the trace, or null when it is dropped. */
    public static String decide(List<SpanData> trace, TailPolicy policy) {
        if (policy.errors() && trace.stream().anyMatch(s -> s.getStatus().getStatusCode() == StatusCode.ERROR)) {
            return "errors";
        }
        long start = trace.stream().mapToLong(SpanData::getStartEpochNanos).min().orElseThrow();
        long end = trace.stream().mapToLong(SpanData::getEndEpochNanos).max().orElseThrow();
        if ((end - start) / 1_000_000 > policy.latencyMs()) {
            return "slow";
        }
        return hashPercent(trace.get(0).getTraceId()) < policy.baselinePercent() ? "baseline" : null;
    }

    public static Map<String, Map<String, Long>> tail(List<SpanData> spans, TailPolicy policy) {
        Map<String, Map<String, Long>> out = new TreeMap<>();
        for (List<SpanData> trace : byTrace(spans).values()) {
            String kind = trace.stream().filter(s -> !s.getParentSpanContext().isValid()).findFirst().orElseThrow()
                    .getAttributes().get(KIND);
            String decision = decide(trace, policy);
            out.computeIfAbsent(decision == null ? "dropped" : "kept", k -> new TreeMap<>()).merge(kind, 1L, Long::sum);
            if (decision != null) {
                out.computeIfAbsent("policy", k -> new TreeMap<>()).merge(decision, 1L, Long::sum);
            }
        }
        return out;
    }
}
