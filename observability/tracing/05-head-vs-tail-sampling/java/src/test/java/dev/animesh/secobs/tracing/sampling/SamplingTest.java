/*
 * What head sampling keeps and loses, the parent-based rules and the forced-sampling attack, and the tail model.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.sampling;

import static org.assertj.core.api.Assertions.assertThat;

import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanContext;
import io.opentelemetry.api.trace.TraceFlags;
import io.opentelemetry.api.trace.TraceState;
import io.opentelemetry.context.Context;
import io.opentelemetry.sdk.trace.samplers.Sampler;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

class SamplingTest {
    static final List<Workload.Request> REQUESTS = Workload.generate(10_000, 7);
    static final Map<String, Long> TOTAL = REQUESTS.stream()
            .collect(Collectors.groupingBy(Workload.Request::kind, Collectors.counting()));

    static Context remote(String traceId, boolean sampled) {
        return Context.root().with(Span.wrap(SpanContext.createFromRemoteParent(traceId, "000000000000000b",
                sampled ? TraceFlags.getSampled() : TraceFlags.getDefault(), TraceState.getDefault())));
    }

    static int traces(List<io.opentelemetry.sdk.trace.data.SpanData> spans) {
        return Sampling.byTrace(spans).size();
    }

    @Test
    void headSamplingKeepsTenPercentOfEverythingIncludingErrors() {
        var kept = Sampling.kindsKept(Sampling.run(REQUESTS, Sampling.head(0.10), 11, r -> Context.root()));
        long all = kept.values().stream().mapToLong(Long::longValue).sum();
        assertThat(all).isBetween(900L, 1100L);
        assertThat((double) kept.getOrDefault("error", 0L) / TOTAL.get("error")).isLessThan(0.25);
    }

    @Test
    void wholeTracesAndConsistentRatios() {
        var ten = Sampling.byTrace(Sampling.run(REQUESTS.subList(0, 3000), Sampling.head(0.10), 11, r -> Context.root()));
        var twenty = Sampling.byTrace(Sampling.run(REQUESTS.subList(0, 3000), Sampling.head(0.20), 11, r -> Context.root()));
        assertThat(ten.values()).allSatisfy(t -> assertThat(t).hasSize(3));
        assertThat(twenty.keySet()).containsAll(ten.keySet());
    }

    @Test
    void aClientCanForceFullSamplingAndOnlyANewRootStopsIt() {
        List<Workload.Request> attack = REQUESTS.subList(0, 1000);
        var randomIds = Workload.seededIds(1000);
        assertThat(traces(Sampling.run(attack, Sampling.head(0.10), 11, r -> remote(randomIds.generateTraceId(), true))))
                .isEqualTo(1000);
        var randomIds2 = Workload.seededIds(1000);
        assertThat(traces(Sampling.run(attack, Sampling.edge(0.10), 11, r -> remote(randomIds2.generateTraceId(), true))))
                .isBetween(70, 130);
        // Chosen ids: the ratio sampler compares the low 64 bits with a bound, so small values always pass.
        assertThat(traces(Sampling.run(attack, Sampling.edge(0.10), 11,
                r -> remote("0000000000000bad" + HexFormat.of().toHexDigits((long) r.index() + 1), true)))).isEqualTo(1000);
        assertThat(Sampling.run(attack.subList(0, 50), Sampling.head(1.0), 11,
                r -> remote("0000000000000bad" + HexFormat.of().toHexDigits((long) r.index() + 1), false))).isEmpty();
    }

    @Test
    void tailKeepsEveryErrorAndSlowTraceAndAboutFivePercentOfTheRest() {
        var result = Sampling.tail(Sampling.run(REQUESTS, Sampler.alwaysOn(), 11, r -> Context.root()),
                Sampling.TailPolicy.standard());
        assertThat(result.get("kept").get("error")).isEqualTo(TOTAL.get("error"));
        assertThat(result.get("kept").get("slow")).isEqualTo(TOTAL.get("slow"));
        assertThat((double) result.get("kept").get("ok") / TOTAL.get("ok")).isBetween(0.04, 0.06);
        assertThat(result.get("policy").get("errors")).isEqualTo(TOTAL.get("error"));
        var none = Sampling.tail(Sampling.run(REQUESTS.subList(0, 200), Sampler.alwaysOn(), 11, r -> Context.root()),
                new Sampling.TailPolicy(false, 1_000_000, 0));
        assertThat(none).containsOnlyKeys("dropped");
    }
}
