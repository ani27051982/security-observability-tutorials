/*
 * The four OpenBao calls the app needs, over plain HTTP: issue, renew, revoke, and a generic write for setup.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.dyndb;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.function.LongSupplier;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

public class OpenBaoClient {

    /** OpenBao answered and will not extend this lease (HTTP 400), for example "lease not found". */
    public static class LeaseRefused extends IllegalStateException {
        LeaseRefused(String message) {
            super(message);
        }
    }

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final String addr;
    private final String token;
    private final LongSupplier clock;

    public OpenBaoClient(String addr, String token, LongSupplier clock) {
        this.addr = addr.replaceAll("/+$", "");
        this.token = token;
        this.clock = clock;
    }

    public Credentials issue(String role) {
        long askedAt = clock.getAsLong();       // before the request: never think a lease lives longer than it does
        JsonNode r = call("GET", "/v1/database/creds/" + role, null);
        return new Credentials(r.path("data").path("username").asString(), r.path("data").path("password").asString(),
                r.path("lease_id").asString(), r.path("lease_duration").asLong(), askedAt);
    }

    public Credentials renew(Credentials c, long increment) {
        long askedAt = clock.getAsLong();
        JsonNode r = call("PUT", "/v1/sys/leases/renew", Map.of("lease_id", c.leaseId(), "increment", increment));
        return new Credentials(c.username(), c.password(), c.leaseId(), r.path("lease_duration").asLong(),
                askedAt);
    }

    public void revoke(Credentials c) {
        call("PUT", "/v1/sys/leases/revoke", Map.of("lease_id", c.leaseId()));
    }

    public JsonNode write(String path, Map<String, ?> body) {
        return call(body == null ? "GET" : "POST", "/v1/" + path, body);
    }

    JsonNode call(String method, String path, Map<String, ?> body) {
        HttpRequest.Builder req = HttpRequest.newBuilder(URI.create(addr + path)).timeout(Duration.ofSeconds(10))
                .header("X-Vault-Token", token).header("Content-Type", "application/json");
        req.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(body)));
        try {
            HttpResponse<String> resp = http.send(req.build(), HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 400 && path.equals("/v1/sys/leases/renew")) {
                throw new LeaseRefused(resp.body());
            }
            if (resp.statusCode() >= 300) {
                throw new IllegalStateException("OpenBao " + method + " " + path + " -> " + resp.statusCode()
                        + " " + resp.body());
            }
            return resp.body().isBlank() ? JSON.createObjectNode() : JSON.readTree(resp.body());
        } catch (IOException e) {
            throw new IllegalStateException("OpenBao unreachable: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }
}
