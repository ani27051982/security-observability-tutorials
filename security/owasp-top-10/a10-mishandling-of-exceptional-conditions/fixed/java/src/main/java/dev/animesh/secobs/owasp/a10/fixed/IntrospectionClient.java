// Calls the token introspection service (RFC 7662 form POST, JSON reply). Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a10.fixed;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

@Component
public class IntrospectionClient {
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(1)).build();
    private final JsonMapper json = JsonMapper.builder().build();
    private final URI url;
    private final Duration timeout;

    public IntrospectionClient(@Value("${a10.auth-url}") String url, @Value("${a10.auth-timeout}") Duration timeout) {
        this.url = URI.create(url);
        this.timeout = timeout;
    }

    /** The parsed reply; throws on network errors, timeouts, non-2xx and non-JSON bodies. */
    public Map<?, ?> introspect(String token) throws IOException, InterruptedException {
        HttpRequest req = HttpRequest.newBuilder(url)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("token=" + URLEncoder.encode(token, StandardCharsets.UTF_8))).build();
        // HttpRequest.timeout() ends with the reply's headers on JDK 21; this limit covers the body too.
        CompletableFuture<HttpResponse<String>> pending = http.sendAsync(req, HttpResponse.BodyHandlers.ofString());
        HttpResponse<String> res;
        try {
            res = pending.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException | ExecutionException e) {
            throw new IOException("introspection did not answer: " + e, e);
        } finally {
            pending.cancel(true);
        }
        if (res.statusCode() / 100 != 2) throw new IOException("introspection answered " + res.statusCode());
        return json.readValue(res.body(), Map.class);
    }
}
