/*
 * Jaeger (GET /api/v3/traces/{id}) and Tempo (GET /api/v2/traces/{id}, TraceQL search, X-Scope-OrgID) clients.
 * Neither API authenticates callers; the tenant header routes, it does not prove who is asking.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.backends;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.TreeSet;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

public final class BackendClients {
    public static class NotFound extends RuntimeException {
        NotFound(String traceId) {
            super("trace " + traceId + " not found");
        }
    }

    static final JsonMapper JSON = JsonMapper.builder().build();
    static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    private BackendClients() {
    }

    static HttpResponse<String> get(String url, String tenant) {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(10)).GET();
        if (tenant != null) {
            b.header("X-Scope-OrgID", tenant);
        }
        try {
            return HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new IllegalStateException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    static List<TraceModel.Span> traceFrom(HttpResponse<String> r, String traceId) {
        if (r.statusCode() == 404) {
            throw new NotFound(traceId);
        }
        if (r.statusCode() != 200) {
            throw new IllegalStateException("HTTP " + r.statusCode() + ": " + r.body());
        }
        List<TraceModel.Span> spans = TraceModel.parse(JSON.readTree(r.body()));
        if (spans.isEmpty()) {
            throw new NotFound(traceId);  // Tempo answers 200 with an empty trace: unknown id or another tenant
        }
        return spans;
    }

    public static List<TraceModel.Span> jaegerTrace(String base, String traceId) {
        return traceFrom(get(base + "/api/v3/traces/" + traceId, null), traceId);
    }

    public static List<TraceModel.Span> tempoTrace(String base, String tenant, String traceId) {
        return traceFrom(get(base + "/api/v2/traces/" + traceId, tenant), traceId);
    }

    public static List<String> tempoSearch(String base, String tenant, String traceql) {
        long now = Instant.now().getEpochSecond();
        String url = base + "/api/search?q=" + URLEncoder.encode(traceql, StandardCharsets.UTF_8)
                + "&start=" + (now - 3600) + "&end=" + (now + 60);
        HttpResponse<String> r = get(url, tenant);
        TreeSet<String> ids = new TreeSet<>();
        for (JsonNode t : JSON.readTree(r.body()).path("traces")) {
            ids.add("0".repeat(32 - t.path("traceID").asString().length()) + t.path("traceID").asString());
        }
        return List.copyOf(ids);
    }
}
