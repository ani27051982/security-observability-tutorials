/*
 * The exemplar and the logs carry the span's trace id; the investigation steps work on responses recorded from the stack.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.collector.correlation;

import static org.assertj.core.api.Assertions.assertThat;

import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.logs.SdkLoggerProvider;
import io.opentelemetry.sdk.logs.data.LogRecordData;
import io.opentelemetry.sdk.logs.export.SimpleLogRecordProcessor;
import io.opentelemetry.sdk.metrics.SdkMeterProvider;
import io.opentelemetry.sdk.metrics.data.DoubleExemplarData;
import io.opentelemetry.sdk.metrics.data.HistogramPointData;
import io.opentelemetry.sdk.testing.exporter.InMemoryLogRecordExporter;
import io.opentelemetry.sdk.testing.exporter.InMemoryMetricReader;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.export.SimpleSpanProcessor;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

class CorrelationTest {
    static final JsonMapper JSON = JsonMapper.builder().build();

    static JsonNode fixture(String name) throws Exception {
        return JSON.readTree(Files.readString(Path.of("src", "test", "resources", "fixtures", name)));
    }

    @Test
    void exemplarAndLogsPointAtTheSlowRequest() throws Exception {
        InMemorySpanExporter spans = InMemorySpanExporter.create();
        InMemoryMetricReader metrics = InMemoryMetricReader.create();
        InMemoryLogRecordExporter logs = InMemoryLogRecordExporter.create();
        try (OpenTelemetrySdk sdk = OpenTelemetrySdk.builder()
                .setTracerProvider(SdkTracerProvider.builder().addSpanProcessor(SimpleSpanProcessor.create(spans)).build())
                .setMeterProvider(SdkMeterProvider.builder().registerMetricReader(metrics).build())
                .setLoggerProvider(SdkLoggerProvider.builder().addLogRecordProcessor(SimpleLogRecordProcessor.create(logs)).build())
                .build()) {
            Checkout checkout = new Checkout(sdk);
            String slow = checkout.handle("c-7", 520);
            var point = (HistogramPointData) metrics.collectAllMetrics().iterator().next().getData().getPoints().iterator().next();
            assertThat(point.getAttributes().asMap()).hasSize(1);  // http.route only
            List<String> exemplarTraces = point.getExemplars().stream().map(e -> ((DoubleExemplarData) e).getSpanContext().getTraceId()).toList();
            assertThat(exemplarTraces).contains(slow);
            List<LogRecordData> records = logs.getFinishedLogRecordItems();
            assertThat(records).extracting(LogRecordData::getSeverityText).containsExactly("INFO", "WARN", "INFO");
            assertThat(records).allSatisfy(r -> assertThat(r.getSpanContext().getTraceId()).isEqualTo(slow));
            String chargeSpan = spans.getFinishedSpanItems().stream().filter(s -> s.getName().equals("payments.charge"))
                    .findFirst().orElseThrow().getSpanId();
            assertThat(records.get(1).getSpanContext().getSpanId()).isEqualTo(chargeSpan);
            checkout.handle("c-8", 1);
        }
    }

    @Test
    void theThreeStepsOnRecordedResponses() throws Exception {
        List<Correlate.Exemplar> slow = Correlate.slowExemplars(fixture("exemplars.json"), 0.5);
        assertThat(slow).hasSize(1);
        assertThat(slow.get(0).le()).isEqualTo("1");
        Correlate.SpanTiming culprit = Correlate.slowestChild(fixture("tempo_trace.json"));
        assertThat(culprit.name()).isEqualTo("payments.charge");
        assertThat(culprit.ms()).isGreaterThan(790);
        List<Correlate.LogLine> lines = Correlate.logLines(fixture("loki_logs.json"));
        assertThat(lines).extracting(Correlate.LogLine::severity).containsExactly("INFO", "WARN", "INFO");
        assertThat(lines.get(1).spanId()).isEqualTo(culprit.spanId());
        JsonNode dup = JSON.readTree("{\"data\":[{\"seriesLabels\":{},\"exemplars\":[{\"labels\":{\"trace_id\":\"a\"},\"value\":\"0.6\"},"
                + "{\"labels\":{\"trace_id\":\"a\"},\"value\":\"0.9\"},{\"labels\":{},\"value\":\"5\"}]}]}");
        assertThat(Correlate.slowExemplars(dup, 0.5)).containsExactly(new Correlate.Exemplar("a", 0.9, ""));
        assertThat(Correlate.hex("", 8)).isEmpty();
        assertThat(Correlate.hex("AAAAAAAAAAE=", 8)).isEqualTo("0000000000000001");
    }
}
