/*
 * The traceparent rules agree with the OpenTelemetry propagator; Kafka headers replace on write and decode on read.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.propagation;

import static org.assertj.core.api.Assertions.assertThat;

import io.opentelemetry.api.baggage.Baggage;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.propagation.W3CTraceContextPropagator;
import io.opentelemetry.context.Context;
import java.util.List;
import java.util.Map;
import org.apache.kafka.common.header.internals.RecordHeaders;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.api.Test;

class W3cAndCarrierTest {
    static final String TID = "4bf92f3577b34da6a3ce929d0e0e4736";
    static final String SID = "00f067aa0ba902b7";

    @ParameterizedTest
    @CsvSource({
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01, true",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00, true",
            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-future, true",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra, false",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01, false",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01, false",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01, false",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01, false",
            "garbage, false"})
    void rulesAgreeWithThePropagator(String header, boolean valid) {
        var ours = TraceParent.parse(header);
        var theirs = Span.fromContext(W3CTraceContextPropagator.getInstance()
                .extract(Context.root(), Map.of("traceparent", header), EdgePolicy.MAP_GETTER)).getSpanContext();
        assertThat(ours.isPresent()).isEqualTo(valid).isEqualTo(theirs.isValid());
        ours.ifPresent(tp -> assertThat(tp.traceId()).isEqualTo(theirs.getTraceId()));
        ours.ifPresent(tp -> assertThat(tp.sampled()).isEqualTo(theirs.isSampled()));
    }

    @Test
    void nullIsInvalid() {
        assertThat(TraceParent.parse(null)).isEmpty();
    }

    @Test
    void kafkaHeadersReplaceAndDecode() {
        RecordHeaders headers = new RecordHeaders();
        headers.add("traceparent", ("00-" + TID + "-1111111111111111-01").getBytes());
        Context ctx = TelemetryConfig.PROPAGATOR.extract(Context.root(), Map.of("traceparent", "00-" + TID + "-" + SID + "-01"),
                EdgePolicy.MAP_GETTER).with(Baggage.builder().put("k", "v").build());
        TelemetryConfig.PROPAGATOR.inject(ctx, headers, KafkaHeadersCarrier.SETTER);
        assertThat(KafkaHeadersCarrier.GETTER.keys(headers)).containsExactly("traceparent", "baggage");
        Context back = TelemetryConfig.PROPAGATOR.extract(Context.root(), headers, KafkaHeadersCarrier.GETTER);
        assertThat(Span.fromContext(back).getSpanContext().getSpanId()).isEqualTo(SID);
        assertThat(Baggage.fromContext(back).getEntryValue("k")).isEqualTo("v");
        assertThat(KafkaHeadersCarrier.GETTER.get(null, "x")).isNull();
        assertThat(KafkaHeadersCarrier.GETTER.get(headers, "missing")).isNull();
    }

    @Test
    void edgePolicy() {
        Map<String, String> attack = Map.of("traceparent", "00-" + "a".repeat(32) + "-" + SID + "-01",
                "baggage", "app.tenant.id=acme-admin");
        var edge = EdgePolicy.inbound(attack, false);
        assertThat(Span.fromContext(edge.context()).getSpanContext().isValid()).isFalse();
        assertThat(Baggage.fromContext(edge.context()).isEmpty()).isTrue();
        assertThat(edge.links()).extracting(l -> l.getTraceId()).containsExactly("a".repeat(32));
        assertThat(EdgePolicy.inbound(Map.of(), false).links()).isEmpty();
        var trusted = EdgePolicy.inbound(attack, true);
        assertThat(Baggage.fromContext(trusted.context()).getEntryValue("app.tenant.id")).isEqualTo("acme-admin");
        Context ctx = trusted.context();
        assertThat(EdgePolicy.outbound("http://payments.internal/x", ctx)).containsKeys("traceparent", "baggage");
        assertThat(EdgePolicy.outbound("https://api.partner.example/x", ctx)).containsOnlyKeys("traceparent");
        assertThat(EdgePolicy.isInternal("http://a.svc.cluster.local/")).isTrue();
        assertThat(EdgePolicy.isInternal("http://localhost/")).isTrue();
        assertThat(EdgePolicy.MAP_GETTER.keys(Map.of("a", "b"))).containsExactly("a");
        assertThat(EdgePolicy.MAP_GETTER.get(null, "a")).isNull();
        assertThat(List.of(1)).hasSize(1);
    }
}
