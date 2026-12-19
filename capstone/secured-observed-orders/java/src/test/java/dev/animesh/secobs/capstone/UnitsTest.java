/*
 * The small parts: redaction (against the Python golden cases), the JSON layout's escaping,
 * the abuse guard's window, injection signatures, routes, and token-failure reasons.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.spi.LoggingEvent;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.BadCredentialsException;
import tools.jackson.databind.JsonNode;

class UnitsTest {

    @Test
    void redactionMatchesThePythonGoldenCases() throws Exception {
        JsonNode cases = LogCapture.JSON.readTree(Path.of("../tests/regression/golden/redaction_cases.json").toFile());
        assertThat(cases.size()).isGreaterThan(5);
        for (JsonNode c : cases) {
            assertThat(Redactor.field(c.get("key").asString(), c.get("value").asString()))
                    .as(c.get("value").asString()).isEqualTo(c.get("redacted").asString());
        }
        assertThat(Redactor.field("note", null)).isNull();
    }

    @Test
    void layoutEscapesNewlinesSoNoLineCanBeForged() {
        JsonLayout layout = new JsonLayout();
        LoggerContext context = new LoggerContext();
        context.setMDCAdapter(new ch.qos.logback.classic.util.LogbackMDCAdapter());
        LoggingEvent e = new LoggingEvent("x", context.getLogger("t"), Level.INFO,
                "ok\n{\"level\":\"INFO\"}\t\u0001", null, null);
        e.addKeyValuePair(new org.slf4j.event.KeyValuePair("password", "hunter2"));
        e.addKeyValuePair(new org.slf4j.event.KeyValuePair("n", 3));
        String line = layout.doLayout(e);
        assertThat(line.trim()).doesNotContain("\n").contains("\\n{\\\"level\\\"", "\\t", "\\u0001",
                "\"password\":\"[REDACTED]\"", "\"n\":3", "\"service\":\"orders-java\"");
    }

    @Test
    void guardWindowAndLock() {
        long[] now = {0};
        AbuseGuard g = new AbuseGuard(3, 10_000, 30_000, () -> now[0]);
        assertThat(g.fail("k")).isFalse();
        assertThat(g.fail("k")).isFalse();
        now[0] = 11_000;
        assertThat(g.fail("k")).isFalse();
        assertThat(g.fail("k")).isFalse();
        assertThat(g.fail("k")).isTrue();
        assertThat(g.locked("k")).isTrue();
        now[0] = 42_000;
        assertThat(g.locked("k")).isFalse();
        assertThat(g.lockSeconds()).isEqualTo(30);
    }

    @Test
    void signaturesAndRoutes() {
        assertThat(InjectionSignatures.of("A1' OR '1'='1")).containsExactly("sql");
        assertThat(InjectionSignatures.of("<script>", "${jndi:x}", "../x", "a\nb", 7))
                .containsExactly("jndi", "log_forging", "path_traversal", "xss");
        assertThat(InjectionSignatures.of("WIDGET-42")).isEmpty();
        assertThat(List.of("/orders", "/orders/7", "/admin/faults", "/wp-login.php").stream().map(ObserveFilter::route))
                .containsExactly("/orders", "/orders/{id}", "/admin/faults", "other");
        assertThat(ErrorHandling.snake("shipToEmail")).isEqualTo("ship_to_email");
    }

    @Test
    void reasonsFromMessages() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.addHeader("Authorization", "Bearer x");
        Map<String, String> cases = Map.of("Jwt used before 2030", "not_yet_valid", "Something else", "invalid",
                "Malformed token", "malformed");
        cases.forEach((msg, reason) ->
                assertThat(SecurityConfig.reason(new BadCredentialsException(msg), req)).isEqualTo(reason));
        assertThat(SecurityConfig.reason(new BadCredentialsException("x"), new MockHttpServletRequest())).isEqualTo("missing");
    }
}
