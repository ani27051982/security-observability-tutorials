/*
 * The REST API in-process with MockMvc.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.burnrate;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class RulesControllerTest {

    @Autowired
    MockMvc mvc;

    @Test
    void rulesAndDetection() throws Exception {
        mvc.perform(get("/rules")).andExpect(status().isOk())
                .andExpect(content().string(containsString("record: slo:sli_error:ratio_rate6h")));
        mvc.perform(get("/rules").param("scale", "60"))
                .andExpect(content().string(containsString("for: 2s")));
        mvc.perform(get("/rules").param("scale", "0")).andExpect(status().isUnprocessableContent());
        mvc.perform(get("/rules").param("scale", "7")).andExpect(status().isUnprocessableContent());
        mvc.perform(get("/detection").param("burn_rate", "20"))
                .andExpect(jsonPath("$.ErrorBudgetFastBurn.minutes").value(46));
        mvc.perform(get("/detection").param("burn_rate", "0")).andExpect(status().isUnprocessableContent());
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
    }
}
