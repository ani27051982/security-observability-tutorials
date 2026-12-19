// Test helpers: a clock the tests move, and a tiny HTTP client that handles one cookie by hand.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a07.fixed;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

final class TestSupport {
    private TestSupport() {}

    static final class MutableClock extends Clock {
        Instant now = Instant.parse("2026-01-01T00:00:10Z");

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    @TestConfiguration
    static class Clocks {
        @Bean @Primary MutableClock testClock() { return new MutableClock(); }
    }

    static final HttpClient CLIENT = HttpClient.newHttpClient();

    static HttpResponse<String> send(String method, String url, String json, String cookie) throws Exception {
        var b = HttpRequest.newBuilder(URI.create(url)).header("Content-Type", "application/json");
        if (cookie != null) b.header("Cookie", cookie);
        b.method(method, json == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(json));
        return CLIENT.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** "NAME=VALUE" of the first Set-Cookie header, or null. */
    static String cookie(HttpResponse<?> r) {
        return r.headers().firstValue("set-cookie").map(v -> v.split(";")[0]).orElse(null);
    }
}
