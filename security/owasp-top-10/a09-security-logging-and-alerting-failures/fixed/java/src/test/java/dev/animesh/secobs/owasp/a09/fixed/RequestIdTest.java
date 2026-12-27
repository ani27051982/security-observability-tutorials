// Over real HTTP: every answer carries X-Request-ID, also a refused or a crashed request, and a crash is an event.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a09.fixed;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
@Import(RequestIdTest.Broken.class)
class RequestIdTest {
    static final String RID = "6f1c2b9e-1d3a-4c5e-9f00-0123456789ab";

    @TestConfiguration
    @RestController
    static class Broken {
        @PostMapping("/broken")
        String broken(@RequestBody String body) {
            throw new IllegalStateException("cannot handle " + body);
        }
    }

    @LocalServerPort int port;

    private HttpResponse<String> post(String path, String json, String requestId) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .header("Content-Type", "application/json").header("X-Request-ID", requestId)
                .POST(HttpRequest.BodyPublishers.ofString(json)).build();
        return HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void aCrashHasARequestIdAndAnEvent(CapturedOutput out) throws Exception {
        var r = post("/broken", "\"secret-in-a-crash\"", RID);
        assertThat(r.statusCode()).isEqualTo(500);
        assertThat(r.headers().firstValue("X-Request-ID")).contains(RID);
        assertThat(r.body()).doesNotContain("secret-in-a-crash");
        var crashes = LoggingDefenceTest.events(out, "sys_crash");
        assertThat(crashes).hasSize(1);
        assertThat(crashes.getFirst()).containsEntry("request_id", RID).containsEntry("resource", "/broken")
                .containsEntry("action", "POST").containsEntry("error", "IllegalStateException").containsKey("source_ip");
        assertThat(((Map<?, ?>) crashes.getFirst().get("log")).get("level")).isEqualTo("ERROR");
        assertThat(crashes.getFirst().toString()).doesNotContain("secret-in-a-crash");
    }

    /** A login without a password is the caller's mistake: 422 as in Python, not a NullPointerException and a 500. */
    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"username\":\"alice\"}", "{\"password\":\"x\"}", "{\"username\":\"alice\",\"password\":null}"})
    void aLoginWithoutAFieldIsRefused(String json, CapturedOutput out) throws Exception {
        var r = post("/login", json, RID);
        assertThat(r.statusCode()).isEqualTo(422);
        assertThat(r.headers().firstValue("X-Request-ID")).contains(RID);
        assertThat(LoggingDefenceTest.events(out, null)).isEmpty();
    }

    @Test
    void answersTheFrameworkWritesCarryTheIdToo() throws Exception {
        assertThat(post("/login", "not json", RID)).satisfies(r -> {
            assertThat(r.statusCode()).isEqualTo(400);
            assertThat(r.headers().firstValue("X-Request-ID")).contains(RID);
        });
        assertThat(post("/no-such-path", "{}", "free text").headers().firstValue("X-Request-ID").orElseThrow())
                .matches(RequestIdFilter.UUID_RE);
    }
}
