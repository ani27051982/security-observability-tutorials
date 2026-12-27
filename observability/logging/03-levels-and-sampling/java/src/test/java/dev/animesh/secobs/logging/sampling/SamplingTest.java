/*
 * Same sampling decisions as Python; the rate limit's cost measured; temporary levels behind a token.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.sampling;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.core.spi.FilterReply;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.logging.LoggingSystem;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest(properties = "admin.token=test-admin-token")
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension.class)
class SamplingTest {

    static final JsonMapper JSON = JsonMapper.builder().build();

    @Autowired
    MockMvc mvc;

    @Autowired
    LoggingSystem loggingSystem;

    @Test
    void decisionsMatchThePythonGoldenFile() throws Exception {
        JsonNode golden = JSON.readTree(Path.of("../tests/regression/golden/sampling_decisions.json").toFile());
        double rate = golden.path("rate").asDouble();
        int checked = 0;
        for (Map.Entry<String, JsonNode> e : golden.path("decisions").properties()) {
            assertThat(Sampling.keepTrace(e.getKey(), rate)).as(e.getKey()).isEqualTo(e.getValue().asBoolean());
            checked++;
        }
        assertThat(checked).isEqualTo(200);
        assertThat(Sampling.keepTrace("f".repeat(32), 1.0)).isTrue();
        assertThat(Sampling.keepTrace("0".repeat(32), 0.0)).isFalse();
    }

    @Test
    void rateLimitKeepsTenPerSecondOfTheHotLoop() {
        AtomicLong clock = new AtomicLong();
        RateLimitingTurboFilter filter = new RateLimitingTurboFilter(10, Set.of("cache.miss"), clock::get);
        ch.qos.logback.classic.Logger logger = ((LoggerContext) LoggerFactory.getILoggerFactory()).getLogger("shop");
        int passed = 0;
        for (int i = 0; i < 30_000; i++) { // 3 cache misses per request, 1,000 requests per second, 10 seconds
            clock.set(i * 1_000_000_000L / 3_000);
            if (filter.decide(null, logger, Level.INFO, "cache.miss", null, null) != FilterReply.DENY) {
                passed++;
            }
        }
        assertThat(passed).isBetween(100, 115); // burst of 10, then 10 per second
        assertThat(filter.pending("shop", "cache.miss")).isPositive();
        assertThat(filter.decide(null, logger, Level.WARN, "cache.miss", null, null)).isEqualTo(FilterReply.NEUTRAL);
        assertThat(filter.decide(null, logger, Level.INFO, "request.received", null, null)).isEqualTo(FilterReply.NEUTRAL);
        assertThat(filter.decide(null, logger, Level.INFO, null, null, null)).isEqualTo(FilterReply.NEUTRAL);
    }

    @Test
    void suppressedCountIsLoggedWhenTheNextLineGetsThrough(CapturedOutput out) {
        AtomicLong clock = new AtomicLong();
        RateLimitingTurboFilter filter = new RateLimitingTurboFilter(1, Set.of("cache.miss"), clock::get);
        ch.qos.logback.classic.Logger logger = ((LoggerContext) LoggerFactory.getILoggerFactory()).getLogger("shop");
        for (int i = 0; i < 5; i++) {
            filter.decide(null, logger, Level.INFO, "cache.miss", null, null);
        }
        clock.set(2_000_000_000L);
        assertThat(filter.decide(null, logger, Level.INFO, "cache.miss", null, null)).isEqualTo(FilterReply.NEUTRAL);
        JsonNode line = out.getOut().lines().filter(l -> l.contains("log.suppressed")).map(JSON::readTree).findFirst().orElseThrow();
        assertThat(line.path("suppressed").asInt()).isEqualTo(4);
    }

    @Test
    void debugForTenMinutesThroughTheAdminApi(CapturedOutput out) throws Exception {
        mvc.perform(get("/work")).andExpect(status().isOk());
        assertThat(out.getOut()).doesNotContain("db.query");
        mvc.perform(put("/admin/loggers/shop.db").contentType(MediaType.APPLICATION_JSON).content("{\"level\":\"DEBUG\"}"))
                .andExpect(status().isForbidden());
        mvc.perform(put("/admin/loggers/shop.db").header("x-admin-token", "test-admin-token")
                .contentType(MediaType.APPLICATION_JSON).content("{\"level\":\"DEBUG\",\"ttlSeconds\":600}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.level").value("DEBUG"));
        mvc.perform(get("/work").param("fail", "true")).andExpect(jsonPath("$.status").value("failed"));
        assertThat(out.getOut()).contains("db.query").contains("payment.failed");
        mvc.perform(get("/admin/loggers/shop.db").header("x-admin-token", "test-admin-token"))
                .andExpect(jsonPath("$.effective_level").value("DEBUG")).andExpect(jsonPath("$.overridden").value(true));
        mvc.perform(put("/admin/loggers/shop").header("x-admin-token", "test-admin-token")
                .contentType(MediaType.APPLICATION_JSON).content("{\"level\":\"LOUD\"}"))
                .andExpect(status().isUnprocessableContent());
        mvc.perform(put("/admin/loggers/shop").header("x-admin-token", "test-admin-token")
                .contentType(MediaType.APPLICATION_JSON).content("{\"ttlSeconds\":60}"))
                .andExpect(status().isUnprocessableContent()); // no level at all
        mvc.perform(get("/admin/loggers/shop").header("x-admin-token", "wrong")).andExpect(status().isForbidden());
        loggingSystem.setLogLevel("shop.db", null);
    }

    @Test
    void overridesExpireAndRememberTheFirstLevel() {
        AtomicLong clock = new AtomicLong();
        TemporaryLevels levels = new TemporaryLevels(loggingSystem, clock::get);
        levels.set("shop.cache", "debug", 60);
        levels.set("shop.cache", "WARN", 60);
        assertThat(levels.active.get("shop.cache").previous()).isNull();
        assertThat(levels.effective("shop.cache")).isEqualTo("WARN");
        clock.set(59_000_000_000L);
        assertThat(levels.expire()).isEmpty();
        clock.set(60_000_000_000L);
        assertThat(levels.expire()).containsExactly("shop.cache");
        assertThat(levels.effective("shop.cache")).isEqualTo("INFO");
        assertThatThrownBy(() -> levels.set("shop", "INFO", 0)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void expiryFilterLogsTheRevert(CapturedOutput out) throws Exception {
        mvc.perform(put("/admin/loggers/shop.payments").header("x-admin-token", "test-admin-token")
                .contentType(MediaType.APPLICATION_JSON).content("{\"level\":\"DEBUG\",\"ttlSeconds\":1}"))
                .andExpect(status().isOk());
        Thread.sleep(1_100);
        mvc.perform(get("/healthz")).andExpect(status().isOk());
        assertThat(out.getOut()).contains("log_level.reverted");
    }

    @Test
    void mainStarts() {
        SamplingApplication.main(new String[] {"--spring.main.web-application-type=none"});
    }
}
