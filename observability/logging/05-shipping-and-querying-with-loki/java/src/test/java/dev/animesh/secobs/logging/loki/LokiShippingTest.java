/*
 * The LogQL builder resists the injection the naive query falls for; the app logs fields the Collector maps.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.loki;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension.class)
class LokiShippingTest {

    static final String ATTACK = "x\" or customer_id=~\".+";

    @Autowired
    MockMvc mvc;

    @Test
    void escapedQueryKeepsTheAttackInsideOneLiteral() {
        String safe = LogQl.logs(Map.of("service_name", "checkout-java"), Map.of("customer_id", "c-1", "order_id", ATTACK));
        assertThat(safe).isEqualTo("{service_name=\"checkout-java\"} | customer_id=\"c-1\" | order_id=\"x\\\" or customer_id=~\\\".+\"");
        assertThat(LogQl.quote("a\\b\n\r\t\u0001")).isEqualTo("\"a\\\\b\\n\\r\\t\\x01\"");
        assertThat(LogQl.selector(Map.of("service_name", "a", "env", "prod"))).isEqualTo("{env=\"prod\", service_name=\"a\"}");
        assertThatThrownBy(() -> LogQl.selector(Map.of())).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> LogQl.name("x) or (y")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void sameStringsAsThePythonBuilder() {
        // the Python unit test asserts the identical string for the same input
        assertThat(LogQl.logs(Map.of("service_name", "checkout-py"), Map.of("customer_id", "c-1", "order_id", ATTACK)))
                .isEqualTo("{service_name=\"checkout-py\"} | customer_id=\"c-1\" | order_id=\"x\\\" or customer_id=~\\\".+\"");
    }

    @Test
    void checkoutLogsFieldsNotSentences(CapturedOutput out) throws Exception {
        mvc.perform(get("/checkout").param("customer", "c-1").param("order_id", "o-1")).andExpect(jsonPath("$.status").value("placed"));
        mvc.perform(get("/checkout").param("customer", "c-1").param("order_id", "o-2").param("fail", "true"))
                .andExpect(jsonPath("$.status").value("failed"));
        mvc.perform(get("/healthz")).andExpect(status().isOk());
        JsonMapper json = JsonMapper.builder().build();
        JsonNode failed = out.getOut().lines().filter(l -> l.contains("payment.failed")).map(json::readTree).findFirst().orElseThrow();
        assertThat(failed.path("log").path("level").asString()).isEqualTo("ERROR");
        assertThat(failed.path("service").path("name").asString()).isEqualTo("checkout-java");
        assertThat(failed.path("order_id").asString()).isEqualTo("o-2");
        assertThat(failed.path("trace_id").asString()).hasSize(32);
    }

    @Test
    void mainStarts() {
        LokiShippingApplication.main(new String[] {"--spring.main.web-application-type=none"});
    }
}
