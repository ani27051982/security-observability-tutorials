/*
 * Runs the orders service in a child JVM under the pinned OpenTelemetry Java agent, receives its OTLP export
 * in-process, and compares the span tree with a golden file. The agent is downloaded by Maven (see pom.xml).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.autoinst;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import io.opentelemetry.proto.collector.trace.v1.ExportTraceServiceRequest;
import io.opentelemetry.proto.common.v1.AnyValue;
import io.opentelemetry.proto.common.v1.KeyValue;
import io.opentelemetry.proto.trace.v1.ResourceSpans;
import io.opentelemetry.proto.trace.v1.ScopeSpans;
import io.opentelemetry.proto.trace.v1.Span;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class AgentSpanTreeTest {
    static final String TOKEN = "dev-only-not-a-secret";
    static final List<String> SHOW = List.of("http.route", "http.response.status_code", "url.query",
            "http.request.header.authorization", "url.full");
    static final List<Span> SPANS = new CopyOnWriteArrayList<>();
    static HttpServer receiver;
    static Process app;
    static int appPort;

    @BeforeAll
    static void startAppUnderTheAgent() throws Exception {
        receiver = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        receiver.createContext("/v1/traces", exchange -> {
            ExportTraceServiceRequest req = ExportTraceServiceRequest.parseFrom(exchange.getRequestBody().readAllBytes());
            for (ResourceSpans rs : req.getResourceSpansList()) {
                for (ScopeSpans ss : rs.getScopeSpansList()) {
                    SPANS.addAll(ss.getSpansList());
                }
            }
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        receiver.start();
        appPort = freePort();
        String agent = System.getProperty("otel.agent.jar");
        assertThat(Path.of(agent)).exists();
        ProcessBuilder pb = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-javaagent:" + agent,
                "-Dotel.service.name=orders-java",
                "-Dotel.traces.exporter=otlp", "-Dotel.metrics.exporter=none", "-Dotel.logs.exporter=none",
                "-Dotel.exporter.otlp.protocol=http/protobuf",
                "-Dotel.exporter.otlp.traces.endpoint=http://127.0.0.1:" + receiver.getAddress().getPort() + "/v1/traces",
                "-Dotel.bsp.schedule.delay=200",
                "-Dotel.instrumentation.http.server.capture-request-headers=authorization",
                "-cp", System.getProperty("java.class.path"),
                OrdersApplication.class.getName(), "--server.port=" + appPort);
        pb.redirectErrorStream(true).redirectOutput(Path.of("target", "agent-app.log").toFile());
        app = pb.start();
        long deadline = System.nanoTime() + Duration.ofSeconds(90).toNanos();
        while (System.nanoTime() < deadline) {
            try {
                if (get("/healthz", null) == 200) {
                    return;
                }
            } catch (IOException notYet) {
                Thread.sleep(300);
            }
        }
        throw new AssertionError("app under the agent did not start: " + Files.readString(Path.of("target", "agent-app.log")));
    }

    @AfterAll
    static void stop() {
        if (app != null) {
            app.destroy();
        }
        receiver.stop(0);
    }

    static int freePort() throws IOException {
        try (ServerSocket s = new ServerSocket(0)) {
            return s.getLocalPort();
        }
    }

    static int get(String path, String bearer) throws IOException {
        HttpURLConnection c = (HttpURLConnection) URI.create("http://127.0.0.1:" + appPort + path).toURL().openConnection();
        if (bearer != null) {
            c.setRequestProperty("Authorization", "Bearer " + bearer);
        }
        int code = c.getResponseCode();
        c.getInputStream().readAllBytes();
        return code;
    }

    static String value(AnyValue v) {
        return switch (v.getValueCase()) {
            case INT_VALUE -> Long.toString(v.getIntValue());
            case ARRAY_VALUE -> v.getArrayValue().getValuesList().stream().map(AgentSpanTreeTest::value)
                    .collect(Collectors.joining(",", "[", "]"));
            default -> v.getStringValue();
        };
    }

    static Map<String, String> attrs(Span s) {
        Map<String, String> m = new TreeMap<>();
        for (KeyValue kv : s.getAttributesList()) {
            m.put(kv.getKey(), value(kv.getValue()));
        }
        return m;
    }

    static List<String> render(List<Span> spans) {
        List<String> out = new ArrayList<>();
        walk(spans, com.google.protobuf.ByteString.EMPTY, 0, out);
        return out;
    }

    static void walk(List<Span> spans, com.google.protobuf.ByteString parent, int depth, List<String> out) {
        List<Span> children = spans.stream().filter(s -> s.getParentSpanId().equals(parent))
                .sorted(Comparator.comparingLong(Span::getStartTimeUnixNano)).toList();
        for (Span s : children) {
            Map<String, String> a = attrs(s);
            String shown = SHOW.stream().filter(a::containsKey).map(k -> k + "=" + a.get(k).replace(":" + appPort, ":PORT"))
                    .collect(Collectors.joining(", "));
            out.add("  ".repeat(depth) + s.getName() + " [" + s.getKind().name().replace("SPAN_KIND_", "") + "]"
                    + (shown.isEmpty() ? "" : " {" + shown + "}"));
            walk(spans, s.getSpanId(), depth + 1, out);
        }
    }

    @Test
    void oneRequestBecomesOneTraceAcrossServerClientServer() throws Exception {
        assertThat(get("/orders/7?token=" + TOKEN, TOKEN)).isEqualTo(200);
        List<Span> trace = List.of();
        long deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
        while (System.nanoTime() < deadline && trace.size() < 3) {
            Thread.sleep(200);
            var orders = SPANS.stream().filter(s -> s.getName().equals("GET /orders/{id}")
                    && attrs(s).containsKey("url.query")).findFirst();
            if (orders.isPresent()) {
                var traceId = orders.get().getTraceId();
                trace = SPANS.stream().filter(s -> s.getTraceId().equals(traceId)).toList();
            }
        }
        List<String> tree = render(trace);
        Path golden = Path.of("src", "test", "resources", "golden", "agent-span-tree.txt");
        String text = String.join("\n", tree) + "\n";
        if (Boolean.getBoolean("updateGolden")) {
            Files.writeString(golden, text, StandardCharsets.UTF_8);
        }
        assertThat(text).isEqualTo(Files.readString(golden));
        assertThat(trace).extracting(s -> HexFormat.of().formatHex(s.getTraceId().toByteArray())).hasSize(3);
    }

    @Test
    void aCapturedAuthorizationHeaderIsExportedAsIs() throws Exception {
        get("/orders/8", TOKEN);
        long deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
        while (System.nanoTime() < deadline) {
            boolean leaked = SPANS.stream().map(AgentSpanTreeTest::attrs)
                    .anyMatch(a -> a.getOrDefault("http.request.header.authorization", "").contains(TOKEN));
            if (leaked) {
                return;  // capture-request-headers=authorization ships the bearer token to the backend as-is
            }
            Thread.sleep(200);
        }
        throw new AssertionError("expected the captured Authorization header in the exported spans");
    }
}
