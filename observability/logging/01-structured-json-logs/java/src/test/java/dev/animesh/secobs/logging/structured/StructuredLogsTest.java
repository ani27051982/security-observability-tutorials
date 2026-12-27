/*
 * Every console line is one JSON document; a traceback is one field; a forged newline stays inside a string.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.structured;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension.class)
class StructuredLogsTest {

    static final String FORGED = "bob\n2026-12-19 10:00:00,000 INFO auth login succeeded user=admin role=superuser";
    static final JsonMapper JSON = JsonMapper.builder().build();

    @Autowired
    MockMvc mvc;

    static List<JsonNode> events(CapturedOutput output) {
        return output.getOut().lines().filter(l -> !l.isBlank()).map(JSON::readTree).toList();
    }

    static JsonNode event(CapturedOutput output, String message) {
        return events(output).stream().filter(e -> e.path("message").asString().equals(message)).findFirst().orElseThrow();
    }

    @Test
    void orderCreatedIsOneJsonEventWithFields(CapturedOutput output) throws Exception {
        mvc.perform(post("/orders").header("x-request-id", "r1").contentType(MediaType.APPLICATION_JSON)
                .content("{\"sku\":\"BOOK-1\",\"qty\":2,\"customer\":\"c-1001\"}"))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.order_id").exists());
        JsonNode created = event(output, "order.created");
        assertThat(created.path("sku").asString()).isEqualTo("BOOK-1");
        assertThat(created.path("qty").asInt()).isEqualTo(2);
        assertThat(created.path("request_id").asString()).isEqualTo("r1");
        assertThat(created.path("log").path("level").asString()).isEqualTo("INFO");
        assertThat(created.path("service").path("name").asString()).isEqualTo("orders");
        assertThat(created.has("@timestamp")).isTrue();
    }

    @Test
    void forgedNewlineStaysInsideTheField(CapturedOutput output) throws Exception {
        String body = JSON.writeValueAsString(new OrderController.Order("PEN-9", 1, FORGED));
        mvc.perform(post("/orders").contentType(MediaType.APPLICATION_JSON).content(body)).andExpect(status().isCreated());
        assertThat(output.getOut().lines().filter(l -> l.startsWith("2026-12-19 10:00:00,000 INFO auth"))).isEmpty();
        assertThat(event(output, "order.created").path("customer").asString()).isEqualTo(FORGED);
    }

    @Test
    void exceptionIsOneEventWithTheStackTraceInAField(CapturedOutput output) throws Exception {
        mvc.perform(get("/orders/o-7/fail").header("x-request-id", "r3"))
                .andExpect(status().isInternalServerError()).andExpect(jsonPath("$.request_id").value("r3"));
        JsonNode failed = event(output, "request.failed");
        assertThat(failed.path("log").path("level").asString()).isEqualTo("ERROR");
        assertThat(failed.path("error").path("type").asString()).isEqualTo("java.lang.IllegalStateException");
        assertThat(failed.path("error").path("stack_trace").asString()).contains("payment provider timed out for o-7");
        assertThat(event(output, "request.completed").path("status").asInt()).isEqualTo(500);
        // every line of the run parsed above: nothing was split
        assertThat(events(output)).allSatisfy(e -> assertThat(e.has("@timestamp")).isTrue());
    }

    @Test
    void aQuoteInTheRequestIdCannotChangeTheErrorAnswer() throws Exception {
        String requestId = "r4\",\"admin\":\"true";
        String body = mvc.perform(get("/orders/o-7/fail").header("x-request-id", requestId))
                .andExpect(status().isInternalServerError()).andReturn().getResponse().getContentAsString();
        JsonNode answer = JSON.readTree(body);
        assertThat(answer.path("request_id").asString()).isEqualTo(requestId);
        assertThat(answer.has("admin")).isFalse();
    }

    @Test
    void healthWithoutRequestIdGetsAGeneratedOne(CapturedOutput output) throws Exception {
        mvc.perform(get("/healthz")).andExpect(status().isOk())
                .andExpect(result -> assertThat(result.getResponse().getHeader("x-request-id")).hasSize(16));
    }

    @Test
    void mainStartsAndStops() {
        try (var ctx = org.springframework.boot.SpringApplication.run(StructuredLogsApplication.class,
                "--server.port=0", "--spring.main.web-application-type=none")) {
            assertThat(ctx.isActive()).isTrue();
        }
        StructuredLogsApplication.main(new String[] {"--server.port=0", "--spring.main.web-application-type=none"});
    }
}
