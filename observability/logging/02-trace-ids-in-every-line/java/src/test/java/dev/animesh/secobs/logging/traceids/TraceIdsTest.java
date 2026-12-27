/*
 * Every line of a request carries the trace id; payments continues the trace; a plain executor loses it.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.traceids;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.opentelemetry.sdk.trace.data.EventData;
import io.opentelemetry.sdk.trace.data.SpanData;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class TraceIdsTest {

    static final String TRACE = "4bf92f3577b34da6a3ce929d0e0e4736";
    static final String PARENT = "00f067aa0ba902b7";
    static final JsonMapper JSON = JsonMapper.builder().build();

    @TestConfiguration
    static class Exporter {
        @Bean
        InMemorySpanExporter spanExporter() {
            return InMemorySpanExporter.create();
        }
    }

    @Autowired
    InMemorySpanExporter spans;

    @LocalServerPort
    int port;

    @BeforeEach
    void reset() {
        spans.reset();
    }

    HttpResponse<String> post(String path, String traceparent) throws Exception {
        HttpRequest.Builder req = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .POST(HttpRequest.BodyPublishers.noBody());
        if (traceparent != null) {
            req.header("traceparent", traceparent);
        }
        return HttpClient.newHttpClient().send(req.build(), HttpResponse.BodyHandlers.ofString());
    }

    static List<JsonNode> events(CapturedOutput out, String... messages) {
        Set<String> wanted = Set.of(messages);
        return out.getOut().lines().filter(l -> l.startsWith("{")).map(JSON::readTree)
                .filter(e -> wanted.contains(e.path("message").asString())).toList();
    }

    @Test
    void incomingTraceparentIsContinuedOnEveryLine(CapturedOutput out) throws Exception {
        HttpResponse<String> r = post("/checkout?orderId=o-9", "00-" + TRACE + "-" + PARENT + "-01");
        assertThat(r.statusCode()).isEqualTo(200);
        assertThat(r.headers().firstValue("x-trace-id")).contains(TRACE);
        List<JsonNode> lines = events(out, "checkout.started", "payment.charged", "fraud.checked", "checkout.completed");
        assertThat(lines).hasSize(4).allSatisfy(e -> {
            assertThat(e.path("trace_id").asString()).isEqualTo(TRACE);
            assertThat(e.path("span_id").asString()).hasSize(16);
            assertThat(e.path("request_id").isMissingNode()).isFalse();
        });
        SpanData server = spans.getFinishedSpanItems().stream()
                .filter(s -> s.getKind() == SpanKind.SERVER && s.getName().equals("POST /payments/charge")).findFirst()
                .orElseThrow();
        SpanData client = spans.getFinishedSpanItems().stream().filter(s -> s.getKind() == SpanKind.CLIENT)
                .findFirst().orElseThrow();
        assertThat(server.getParentSpanId()).isEqualTo(client.getSpanId());
        JsonNode payment = events(out, "payment.charged").get(0);
        assertThat(payment.path("span_id").asString()).isEqualTo(server.getSpanId());
    }

    @Test
    void naiveExecutorStartsAnOrphanTraceAndLosesTheRequestId(CapturedOutput out) throws Exception {
        post("/checkout?pool=naive", "00-" + TRACE + "-" + PARENT + "-01");
        JsonNode fraud = events(out, "fraud.checked").get(0);
        assertThat(fraud.path("trace_id").asString()).isNotEqualTo(TRACE).hasSize(32);
        assertThat(fraud.path("request_id").isMissingNode()).isTrue();
        Set<String> traces = spans.getFinishedSpanItems().stream().map(SpanData::getTraceId).collect(Collectors.toSet());
        assertThat(traces).hasSize(2);
    }

    @Test
    void aCrashedRequestIsLoggedAndItsSpanSaysSo(CapturedOutput out) throws Exception {
        System.setProperty("payments.url", "http://127.0.0.1:1"); // nobody listens there: the RestClient throws
        try {
            HttpResponse<String> r = post("/checkout", "00-" + TRACE + "-" + PARENT + "-01");
            assertThat(r.statusCode()).isEqualTo(500);
            assertThat(r.headers().firstValue("x-trace-id")).contains(TRACE);
        } finally {
            System.clearProperty("payments.url");
        }
        List<JsonNode> completed = events(out, "request.completed");
        assertThat(completed).hasSize(1);
        JsonNode line = completed.getFirst();
        assertThat(line.path("status").asInt()).isEqualTo(500);
        assertThat(line.path("trace_id").asString()).isEqualTo(TRACE);
        assertThat(line.path("log").path("level").asString()).isEqualTo("ERROR");
        assertThat(line.path("error").path("stack_trace").asString()).contains("ResourceAccessException");
        SpanData server = spans.getFinishedSpanItems().stream().filter(s -> s.getKind() == SpanKind.SERVER).findFirst()
                .orElseThrow();
        assertThat(server.getStatus().getStatusCode()).isEqualTo(StatusCode.ERROR);
        assertThat(server.getAttributes().get(AttributeKey.longKey("http.response.status_code"))).isEqualTo(500);
        assertThat(server.getEvents()).extracting(EventData::getName).containsExactly("exception");
    }

    @Test
    void unsampledTraceLogsIdsButExportsNothing(CapturedOutput out) throws Exception {
        post("/checkout", "00-" + TRACE + "-" + PARENT + "-00");
        assertThat(events(out, "checkout.started").get(0).path("trace_sampled").asBoolean()).isFalse();
        assertThat(spans.getFinishedSpanItems()).isEmpty();
    }

    @Test
    void newTraceWithoutHeaderAndNoIdsOutsideASpan(CapturedOutput out) throws Exception {
        String traceId = post("/checkout", null).headers().firstValue("x-trace-id").orElseThrow();
        assertThat(events(out, "checkout.started", "checkout.completed"))
                .allSatisfy(e -> assertThat(e.path("trace_id").asString()).isEqualTo(traceId));
        org.slf4j.LoggerFactory.getLogger("boot").info("outside.any.span");
        assertThat(events(out, "outside.any.span").get(0).has("trace_id")).isFalse();
    }

    @Test
    void healthAndExporterWiring() throws Exception {
        HttpResponse<String> health = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/healthz")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(health.body()).contains("ok");
        try (var sdk = new TracingConfig().openTelemetry("checkout", "http://127.0.0.1:9", null)) {
            assertThat(sdk.getTracerProvider()).isNotNull();
        }
    }

    @Test
    void mainStarts() {
        TraceIdsApplication.main(new String[] {"--spring.main.web-application-type=none"});
    }
}
