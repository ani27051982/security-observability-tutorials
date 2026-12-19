/*
 * Runs one probe: an HTTP check or the create-then-read journey. Never throws: every failure is a
 * result with a reason, because "the prober crashed" must never look like "the app is fine".
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.synthetic;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Prober {

    public record Result(String check, boolean success, double durationS, int statusCode, String reason) { }

    private static final Pattern ID = Pattern.compile("\"id\"\\s*:\\s*(\\d+)");
    private final HttpClient client;
    private final ProbeConfig config;

    public Prober(HttpClient client, ProbeConfig config) {
        this.client = client;
        this.config = config;
    }

    public ProbeConfig config() {
        return config;
    }

    public Result run(ProbeConfig.Check check) {
        Map<String, Object> module = config.modules().get(check.module());
        long start = System.nanoTime();
        try {
            return check.module().equals("journey") ? journey(check, module, start) : http(check, module, start);
        } catch (HttpTimeoutException e) {
            return fail(check, start, "timeout", 0);
        } catch (IOException | RuntimeException e) {
            return fail(check, start, "connection_failed", 0);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return fail(check, start, "interrupted", 0);
        }
    }

    @SuppressWarnings("unchecked")
    Result http(ProbeConfig.Check check, Map<String, Object> module, long start) throws IOException, InterruptedException {
        HttpRequest req = HttpRequest.newBuilder(URI.create(check.url())).timeout(timeout(module))
                .method((String) module.getOrDefault("method", "GET"), HttpRequest.BodyPublishers.noBody()).build();
        HttpResponse<String> r = client.send(req, HttpResponse.BodyHandlers.ofString());
        List<Integer> valid = (List<Integer>) module.getOrDefault("valid_status_codes", List.of(200));
        if (!valid.contains(r.statusCode())) {
            return fail(check, start, "unexpected_status", r.statusCode());
        }
        if (check.bodyMustContain() != null && !r.body().replace(" ", "").contains(check.bodyMustContain())) {
            return fail(check, start, "body_mismatch", r.statusCode());
        }
        return new Result(check.name(), true, seconds(start), r.statusCode(), "");
    }

    Result journey(ProbeConfig.Check check, Map<String, Object> module, long start)
            throws IOException, InterruptedException {
        HttpRequest create = HttpRequest.newBuilder(URI.create(check.url() + "/orders")).timeout(timeout(module))
                .header("Content-Type", "application/json").header("X-Synthetic", "true")
                .POST(HttpRequest.BodyPublishers.ofString("{\"sku\":\"SYNTHETIC-1\",\"quantity\":1}")).build();
        HttpResponse<String> created = client.send(create, HttpResponse.BodyHandlers.ofString());
        if (created.statusCode() != 201) {
            return fail(check, start, "create_failed", created.statusCode());
        }
        Matcher id = ID.matcher(created.body());
        if (!id.find()) {
            return fail(check, start, "connection_failed", created.statusCode());
        }
        HttpRequest read = HttpRequest.newBuilder(URI.create(check.url() + "/orders/" + id.group(1)))
                .timeout(timeout(module)).header("X-Synthetic", "true").GET().build();
        HttpResponse<String> got = client.send(read, HttpResponse.BodyHandlers.ofString());
        if (got.statusCode() != 200) {
            return fail(check, start, "read_failed", got.statusCode());
        }
        if (!got.body().replace(" ", "").contains("\"sku\":\"SYNTHETIC-1\"")) {
            return fail(check, start, "body_mismatch", got.statusCode());
        }
        double took = seconds(start);
        double slowAfterMs = ((Number) module.getOrDefault("slow_after_ms", 1e9)).doubleValue();
        if (took * 1000 > slowAfterMs) {
            return new Result(check.name(), false, took, got.statusCode(), "slow");
        }
        return new Result(check.name(), true, took, got.statusCode(), "");
    }

    static Duration timeout(Map<String, Object> module) {
        return Duration.ofMillis((long) (((Number) module.getOrDefault("timeout_s", 2)).doubleValue() * 1000));
    }

    static double seconds(long start) {
        return (System.nanoTime() - start) / 1e9;
    }

    static Result fail(ProbeConfig.Check check, long start, String reason, int status) {
        return new Result(check.name(), false, seconds(start), status, reason);
    }
}
