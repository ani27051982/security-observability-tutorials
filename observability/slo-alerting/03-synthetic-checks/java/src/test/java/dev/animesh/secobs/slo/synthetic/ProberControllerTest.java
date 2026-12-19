/*
 * The prober's HTTP API in-process, probing a stub target.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.synthetic;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.IOException;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class ProberControllerTest {

    static final StubTarget TARGET = start();

    @Autowired
    MockMvc mvc;

    @Autowired
    ProberController controller;

    static StubTarget start() {
        try {
            return new StubTarget();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("probe.target", TARGET::base);
        r.add("probe.interval-ms", () -> "3600000");
    }

    @AfterAll
    static void stop() {
        TARGET.close();
    }

    @Test
    void probeMetricsAndResults() throws Exception {
        TARGET.mode = "ok";
        mvc.perform(get("/probe").param("target", "orders-health"))
                .andExpect(content().string(containsString("probe_success 1")));
        mvc.perform(get("/probe").param("target", "nope")).andExpect(status().isNotFound());
        TARGET.mode = "down";
        controller.probeAll();
        mvc.perform(get("/results")).andExpect(jsonPath("$.orders-health.reason").value("unexpected_status"));
        mvc.perform(get("/metrics")).andExpect(content().string(containsString(
                "synthetic_probe_failures_total{check=\"orders-journey\",reason=\"create_failed\"} 1")));
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
        TARGET.mode = "ok";
    }
}
