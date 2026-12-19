/*
 * The REST API in-process with MockMvc: posted request data in, report and decision out.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.budget;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class BudgetControllerTest {

    @Autowired
    MockMvc mvc;

    static String requests(int n, int slowEvery) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < n; i++) {
            sb.append(i == 0 ? "" : ",").append("{\"ts\":").append(60 * i).append(",\"status\":200,\"latency_ms\":")
                    .append(i % slowEvery == 0 ? 450 : 20).append('}');
        }
        return sb.append(']').toString();
    }

    @Test
    void latencyBudgetIsSpentWhenTenPercentAreSlow() throws Exception {
        mvc.perform(post("/v1/budget").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"slo\":\"orders-latency\",\"requests\":" + requests(100, 10) + "}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.events").value(100))
                .andExpect(jsonPath("$.bad").value(10))
                .andExpect(jsonPath("$.decision").value("freeze"));
    }

    @Test
    void availabilityIsUntouchedAndAtSelectsTheMinute() throws Exception {
        mvc.perform(post("/v1/budget").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"requests\":" + requests(100, 10) + ",\"at\":5940}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bad").value(0))
                .andExpect(jsonPath("$.decision").value("normal"))
                .andExpect(jsonPath("$.action").value("Ship as usual."));
    }

    @Test
    void badInputIsRejected() throws Exception {
        mvc.perform(post("/v1/budget").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"slo\":\"nope\",\"requests\":" + requests(1, 10) + "}"))
                .andExpect(status().isNotFound());
        mvc.perform(post("/v1/budget").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"requests\":[{\"ts\":1,\"status\":200,\"latency_ms\":1,\"path\":\"/healthz\"}]}"))
                .andExpect(status().isUnprocessableContent());
        mvc.perform(post("/v1/budget").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"requests\":[{\"ts\":1,\"status\":999,\"latency_ms\":1}]}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void policyAndHealth() throws Exception {
        mvc.perform(get("/v1/policy")).andExpect(status().isOk())
                .andExpect(jsonPath("$.rules[0].decision").value("freeze"));
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
    }
}
