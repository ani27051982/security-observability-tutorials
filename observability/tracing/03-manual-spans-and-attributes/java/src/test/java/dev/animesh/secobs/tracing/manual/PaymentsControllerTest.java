/*
 * The payments spans: attributes, events, one recorded exception, links, limits, and the redactor at work.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.manual;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.opentelemetry.sdk.trace.data.SpanData;
import io.opentelemetry.sdk.trace.export.SpanExporter;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = "payments.debug-body=true")
@AutoConfigureMockMvc
class PaymentsControllerTest {
    static final InMemorySpanExporter EXPORTER = InMemorySpanExporter.create();
    static final String CARD = "4111 1111 1111 1111";

    @TestConfiguration
    static class Spans {
        @Bean
        @Primary
        SpanExporter inMemory() {
            return EXPORTER;
        }
    }

    @Autowired
    MockMvc mvc;

    @BeforeEach
    void reset() {
        EXPORTER.reset();
    }

    Map<String, SpanData> pay(String card, long cents, String email, int expected) throws Exception {
        mvc.perform(post("/pay").contentType(MediaType.APPLICATION_JSON).content(
                "{\"card_number\":\"" + card + "\",\"amount_cents\":" + cents + ",\"currency\":\"EUR\",\"email\":\"" + email + "\"}"))
                .andExpect(status().is(expected));
        return EXPORTER.getFinishedSpanItems().stream().collect(Collectors.toMap(SpanData::getName, Function.identity()));
    }

    static String everything(Map<String, SpanData> spans) {
        return spans.values().stream().map(s -> s.getAttributes() + " " + s.getEvents().stream()
                .map(e -> e.getAttributes().toString()).collect(Collectors.joining())).collect(Collectors.joining());
    }

    @Test
    void anAuthorizedPaymentWithTheDebugBodyRedacted() throws Exception {
        Map<String, SpanData> spans = pay(CARD, 4999, "ana@shop.example", 201);
        SpanData auth = spans.get("payment.authorize");
        assertThat(auth.getAttributes().get(AttributeKey.stringKey("app.card.last4"))).isEqualTo("1111");
        assertThat(auth.getEvents()).extracting("name").containsExactly("fraud.checked");
        assertThat(spans.get("POST").getParentSpanId()).isEqualTo(auth.getSpanId());
        String all = everything(spans);
        assertThat(all).doesNotContain(CARD, "ana@shop.example").contains("[REDACTED:card_number]", "[REDACTED:email]");
    }

    @Test
    void aTimeoutIsOneExceptionEventAndAnErrorStatus() throws Exception {
        Map<String, SpanData> spans = pay("4000000000000005", 1000, "bo@shop.example", 504);
        SpanData client = spans.get("POST");
        assertThat(client.getStatus().getStatusCode()).isEqualTo(StatusCode.ERROR);
        assertThat(client.getStatus().getDescription()).isEqualTo("gateway timeout");
        assertThat(client.getEvents()).extracting("name").containsExactly("exception");
        assertThat(client.getEvents().get(0).getAttributes().get(AttributeKey.stringKey("exception.message")))
                .isEqualTo("acquirer did not answer in 3000 ms");
        assertThat(spans.get("POST /pay").getStatus().getStatusCode()).isEqualTo(StatusCode.ERROR);
    }

    @Test
    void blockedIsAnOutcomeNotAnError() throws Exception {
        SpanData auth = pay("5555555555554444", 95000, "x@bad.test", 402).get("payment.authorize");
        assertThat(auth.getStatus().getStatusCode()).isEqualTo(StatusCode.UNSET);
        assertThat(auth.getAttributes().get(AttributeKey.stringKey("app.payment.outcome"))).isEqualTo("blocked");
    }

    @Test
    void settlementLinksToEveryPayment() throws Exception {
        mvc.perform(post("/settle")).andExpect(status().isOk());  // drain what earlier tests authorized
        for (int i = 0; i < 3; i++) {
            EXPORTER.reset();
            pay(CARD, 100, "a@shop.example", 201);
        }
        EXPORTER.reset();
        mvc.perform(post("/settle")).andExpect(status().isOk());
        SpanData batch = EXPORTER.getFinishedSpanItems().get(0);
        assertThat(batch.getParentSpanContext().isValid()).isFalse();
        assertThat(batch.getLinks()).hasSize(3);
        mvc.perform(get("/healthz")).andExpect(status().isOk());
    }

    @Test
    void mainStarts() {
        org.junit.jupiter.api.Assertions.assertDoesNotThrow(
                () -> PaymentsApplication.main(new String[] {"--spring.main.web-application-type=none"}));
    }
}
