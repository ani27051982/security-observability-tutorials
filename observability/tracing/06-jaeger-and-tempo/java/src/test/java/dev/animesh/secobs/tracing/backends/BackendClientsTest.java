/*
 * Parses the responses recorded from real Jaeger 2.23.0 and Tempo, and drives the clients against a stub server.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.backends;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class BackendClientsTest {
    static final Path FIXTURES = Path.of("src", "test", "resources", "fixtures");
    static String jaegerJson;
    static String tempoJson;
    static String traceId;
    static HttpServer server;
    static String base;
    static final List<String> TENANTS = new CopyOnWriteArrayList<>();

    @BeforeAll
    static void start() throws IOException {
        jaegerJson = Files.readString(FIXTURES.resolve("jaeger_trace.json"));
        tempoJson = Files.readString(FIXTURES.resolve("tempo_trace.json"));
        traceId = TraceModel.parse(BackendClients.JSON.readTree(jaegerJson)).get(0).traceId();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            String tenant = ex.getRequestHeaders().getFirst("X-Scope-OrgID");
            TENANTS.add(String.valueOf(tenant));
            String body;
            int code = 200;
            if (path.equals("/api/v3/traces/" + traceId)) {
                body = jaegerJson;
            } else if (path.equals("/api/v2/traces/" + traceId)) {
                body = "shop".equals(tenant) ? tempoJson : "{\"trace\":{}}";
            } else if (path.equals("/api/search")) {
                body = "{\"traces\":[{\"traceID\":\"" + traceId.replaceFirst("^0+", "") + "\"}]}";
            } else if (path.startsWith("/api/v3/traces/fail")) {
                code = 500;
                body = "boom";
            } else {
                code = 404;
                body = "{}";
            }
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(code, bytes.length);
            ex.getResponseBody().write(bytes);
            ex.close();
        });
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterAll
    static void stop() {
        server.stop(0);
    }

    @Test
    void bothBackendsGiveTheSameTree() {
        var jaeger = BackendClients.jaegerTrace(base, traceId);
        var tempo = BackendClients.tempoTrace(base, "shop", traceId);
        assertThat(TraceModel.tree(jaeger)).isEqualTo(TraceModel.tree(tempo)).containsExactly(
                "frontend: GET /cart/checkout [SERVER] UNSET",
                "  frontend: POST [CLIENT] UNSET",
                "    checkout: POST /checkout [SERVER] ERROR",
                "      payments: charge [SERVER] ERROR");
        assertThat(jaeger.stream().sorted(Comparator.comparing(TraceModel.Span::spanId)).toList())
                .isEqualTo(tempo.stream().sorted(Comparator.comparing(TraceModel.Span::spanId)).toList());
        assertThat(TENANTS).contains("shop");
    }

    @Test
    void anotherTenantSeesNothingAndMissingTracesAreNotFound() {
        assertThatThrownBy(() -> BackendClients.tempoTrace(base, "other", traceId)).isInstanceOf(BackendClients.NotFound.class);
        assertThatThrownBy(() -> BackendClients.jaegerTrace(base, "f".repeat(32))).isInstanceOf(BackendClients.NotFound.class);
        assertThatThrownBy(() -> BackendClients.jaegerTrace(base, "fail")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> BackendClients.jaegerTrace("http://127.0.0.1:1", "x")).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void traceqlSearchPadsIds() {
        assertThat(BackendClients.tempoSearch(base, "shop", "{ status = error }")).containsExactly(traceId);
    }

    @Test
    void listAttributesAreRead() {
        // The Java agent puts process.command_args, a list, on every resource.
        var spans = TraceModel.parse(BackendClients.JSON.readTree("""
                {"resourceSpans":[{"resource":{"attributes":[
                  {"key":"process.command_args","value":{"arrayValue":{"values":[{"stringValue":"java"},{"stringValue":"-jar"}]}}},
                  {"key":"service.name","value":{"stringValue":"payments"}}]},
                 "scopeSpans":[{"spans":[{"traceId":"%s","spanId":"0000000000000002","name":"x","attributes":[
                  {"key":"empty","value":{}},{"key":"list","value":{"arrayValue":{"values":[{"intValue":"7"}]}}},
                  {"key":"none","value":{"arrayValue":{}}}]}]}]}]}""".formatted("1".repeat(32))));
        assertThat(spans.get(0).service()).isEqualTo("payments");
        assertThat(spans.get(0).attributes()).containsEntry("list", "[7]").containsEntry("empty", "").containsEntry("none", "[]");
    }

    @Test
    void idsAreHexOrBase64() {
        assertThat(TraceModel.hexId("g3U7UZr2ONMo/gFJBlWsKA==", 16)).isEqualTo("83753b519af638d328fe01490655ac28");
        assertThat(TraceModel.hexId("", 8)).isEmpty();
        assertThatThrownBy(() -> TraceModel.hexId("AAAA", 16)).isInstanceOf(IllegalArgumentException.class);
        var named = BackendClients.JSON.readTree("{\"kind\":\"SPAN_KIND_CLIENT\"}");
        assertThat(TraceModel.enumName(named.path("kind"), TraceModel.KINDS, "SPAN_KIND_")).isEqualTo("CLIENT");
        assertThat(TraceModel.enumName(named.path("missing"), TraceModel.STATUS, "STATUS_CODE_")).isEqualTo("UNSET");
    }
}
