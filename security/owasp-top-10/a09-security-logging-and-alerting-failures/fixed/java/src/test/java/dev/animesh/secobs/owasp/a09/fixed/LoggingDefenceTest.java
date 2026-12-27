// Defence tests: one ECS JSON event per security decision, CRLF kept inside a field, no passwords, a detector.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a09.fixed;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension.class)
@Import(LoggingDefenceTest.Clocks.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class LoggingDefenceTest {
    static final String FORGED = "2026-01-01T00:00:00.000Z  INFO 1 --- [main] security : login succeeded for admin";
    static final JsonMapper JSON = JsonMapper.builder().build();

    static final class MutableClock extends Clock {
        Instant now = Instant.parse("2026-01-01T00:00:00Z");

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    @TestConfiguration
    static class Clocks {
        @Bean @Primary MutableClock testClock() { return new MutableClock(); }
    }

    @Autowired MockMvc mvc;
    @Autowired MutableClock clock;
    @Autowired SecurityEvents security;

    private ResultActions login(String user, String password) throws Exception {
        return mvc.perform(post("/login").contentType(MediaType.APPLICATION_JSON)
                .content(JSON.writeValueAsString(Map.of("username", user, "password", password))));
    }

    /** Security events from the captured console, parsed from ECS JSON lines. */
    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> events(CapturedOutput out, String action) {
        return out.getOut().lines().filter(l -> l.startsWith("{") && l.contains("\"logger\":\"security\""))
                .map(l -> (Map<String, Object>) JSON.readValue(l, Map.class))
                .filter(e -> action == null || action.equals(((Map<String, Object>) e.get("event")).get("action")))
                .toList();
    }

    @Test
    void crlfStaysInsideOneJsonField(CapturedOutput out) throws Exception {
        login("mallory\n" + FORGED + "\n", "x");
        assertThat(out.getOut().lines()).doesNotContain(FORGED);
        var e = events(out, "authn_login_fail");
        assertThat(e).hasSize(1);
        assertThat(e.getFirst().get("user")).isEqualTo("mallory\n" + FORGED + "\n");
        assertThat(e.getFirst().get("message")).isEqualTo("authn_login_fail");
        assertThat(events(out, "authn_login_success")).isEmpty();
    }

    @Test
    void longInputIsTruncatedAndNoPasswordIsLogged(CapturedOutput out) throws Exception {
        login("x".repeat(10_000), "correct-horse-battery-staple-8");
        login("alice", "correct-horse-battery-staple-9");
        assertThat(events(out, "authn_login_fail").getFirst().get("user")).isEqualTo("x".repeat(128) + "...(truncated)");
        assertThat(out.getOut()).doesNotContain("correct-horse");
        assertThat(events(out, "authn_login_success").getFirst().get("user")).isEqualTo("alice");
    }

    @Test
    void probingAndAdminActionsAreEvents(CapturedOutput out) throws Exception {
        for (String name : new String[] {"alice", "admin"}) {
            mvc.perform(delete("/admin/users/" + name).header("X-User", "mallory")).andExpect(status().isForbidden());
        }
        mvc.perform(delete("/admin/users/bob").header("X-User", "admin")).andExpect(jsonPath("$.deleted").value("bob"));
        mvc.perform(delete("/admin/users/bob").header("X-User", "admin")).andExpect(status().isNotFound());
        var denied = events(out, "authz_fail");
        assertThat(denied).extracting(e -> e.get("resource")).containsExactly("/admin/users/alice", "/admin/users/admin");
        assertThat(denied).allSatisfy(e -> assertThat(e.get("user")).isEqualTo("mallory"));
        var deleted = events(out, "user_deleted");
        assertThat(deleted).hasSize(1);
        assertThat(deleted.getFirst()).containsEntry("user", "admin").containsEntry("target", "bob");
    }

    @Test
    void requestIdIsEchoedOnlyWhenItIsAUuid(CapturedOutput out) throws Exception {
        String rid = "6f1c2b9e-1d3a-4c5e-9f00-0123456789ab";
        mvc.perform(post("/login").header("X-Request-ID", rid).contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"alice\",\"password\":\"x\"}")).andExpect(header().string("X-Request-ID", rid));
        mvc.perform(post("/login").header("X-Request-ID", "free text").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"alice\",\"password\":\"x\"}")).andExpect(header().string("X-Request-ID",
                        org.hamcrest.Matchers.matchesPattern(RequestIdFilter.UUID_RE)));
        assertThat(events(out, null).getFirst().get("request_id")).isEqualTo(rid);
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
    }

    @Test
    void bruteForceRaisesOneErrorEventAndSuccessAfterFailIsFlagged(CapturedOutput out) throws Exception {
        for (int i = 0; i < 12; i++) {
            login("alice", "guess");
            clock.now = clock.now.plusSeconds(1);
        }
        var burst = events(out, "authn_brute_force_suspected");
        assertThat(burst).hasSize(1);
        assertThat(burst.getFirst()).containsEntry("user", "alice").containsEntry("failures", 10);
        assertThat(((Map<?, ?>) burst.getFirst().get("log")).get("level")).isEqualTo("ERROR");
        login("alice", "correct-horse-battery-staple-9").andExpect(status().isOk());
        assertThat(events(out, "authn_login_successafterfail").getFirst()).containsEntry("previous_failures", 12);
    }

    @Test
    void slowGuessingStaysBelowTheDetector(CapturedOutput out) throws Exception {
        for (int i = 0; i < 15; i++) {
            login("alice", "guess");
            clock.now = clock.now.plusSeconds(10);
        }
        assertThat(events(out, "authn_brute_force_suspected")).isEmpty();
        assertThat(events(out, "authn_login_fail")).hasSize(15);
    }

    @Test
    void madeUpNamesAreEventsButGetNoCounter(CapturedOutput out) throws Exception {
        for (int i = 0; i < 50; i++) login("no-such-user-" + i, "x");
        assertThat(events(out, "authn_login_fail")).hasSize(50);
        assertThat(security.failures).isEmpty();               // the attacker chooses these names, so they must not stay
        login("bob", "x");
        assertThat(security.failures).containsOnlyKeys("bob");
        mvc.perform(delete("/admin/users/bob").header("X-User", "admin")).andExpect(status().isOk());
        assertThat(security.failures).isEmpty();
    }

    @Test
    void mainStarts() {
        LoggingApplication.main(new String[] {"--server.port=0", "--spring.main.web-application-type=none"});
    }
}
