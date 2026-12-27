// A handler that throws: the 500 leaves through the container's error page, with the same headers.
// Runs on a real port, because MockMvc has no error dispatch.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.headers;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(CrashHeadersTest.Crash.class)
class CrashHeadersTest {
    @RestController
    static class Crash {
        @GetMapping("/fixed/crash")
        String crash() {
            throw new IllegalStateException("db-password in this message");
        }
    }

    @Value("${local.server.port}")
    int port;

    @Test
    void aCrashAnswersWithTheSameHeaders() throws Exception {
        try (HttpClient client = HttpClient.newHttpClient()) {
            HttpResponse<String> r = client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/fixed/crash"))
                    .header("Accept", "application/json").build(), HttpResponse.BodyHandlers.ofString());
            assertThat(r.statusCode()).isEqualTo(500);
            assertThat(r.body()).doesNotContain("db-password");
            assertThat(r.headers().allValues("Strict-Transport-Security")).containsExactly("max-age=63072000 ; includeSubDomains");
            assertThat(r.headers().allValues("Content-Security-Policy"))
                    .containsExactly("default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
            assertThat(r.headers().allValues("X-Content-Type-Options")).containsExactly("nosniff");
            assertThat(r.headers().allValues("X-Frame-Options")).containsExactly("DENY");
            assertThat(r.headers().allValues("Referrer-Policy")).containsExactly("no-referrer");
            assertThat(r.headers().allValues("Cross-Origin-Resource-Policy")).containsExactly("same-origin");
            assertThat(r.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
        }
    }
}
