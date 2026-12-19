/*
 * The checkout's span tree, resource and status rules, captured with an in-memory exporter.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.concepts;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.opentelemetry.sdk.trace.data.SpanData;
import io.opentelemetry.sdk.trace.export.SpanExporter;
import java.util.List;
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

@SpringBootTest(properties = "tracing.environment=test")
@AutoConfigureMockMvc
class CheckoutControllerTest {
    static final InMemorySpanExporter EXPORTER = InMemorySpanExporter.create();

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

    private List<SpanData> checkout(String card, int expected) throws Exception {
        mvc.perform(post("/checkout").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"items\":[{\"sku\":\"A1\",\"cents\":900}],\"card\":\"" + card + "\"}"))
                .andExpect(status().is(expected));
        return EXPORTER.getFinishedSpanItems();
    }

    @Test
    void aPaidCheckoutIsOneTraceWithOneServerRoot() throws Exception {
        List<SpanData> spans = checkout("4242-4242-4242-4242", 201);
        assertThat(SpanTree.render(spans, List.of("http.response.status_code", "db.system.name"))).containsExactly(
                "POST /checkout [SERVER] UNSET {http.response.status_code=201}",
                "  inventory.reserve [INTERNAL] UNSET",
                "  SELECT orders [CLIENT] UNSET {db.system.name=postgresql}",
                "  POST [CLIENT] UNSET {http.response.status_code=201}");
        assertThat(SpanTree.problems(spans)).isEmpty();
        spans.forEach(s -> assertThat(SemconvLint.lint(s.getAttributes().asMap().keySet().stream()
                .map(AttributeKey::getKey).collect(java.util.stream.Collectors.toSet()))).isEmpty());
    }

    @Test
    void theResourceNamesTheServiceOnce() throws Exception {
        List<SpanData> spans = checkout("4242", 201);
        var resource = spans.get(0).getResource().getAttributes();
        assertThat(resource.get(AttributeKey.stringKey("service.name"))).isEqualTo("shop");
        assertThat(resource.get(AttributeKey.stringKey("deployment.environment.name"))).isEqualTo("test");
        assertThat(spans).allSatisfy(s -> assertThat(s.getResource()).isSameAs(spans.get(0).getResource()));
        assertThat(spans).allSatisfy(s -> assertThat(s.getAttributes().get(AttributeKey.stringKey("service.name"))).isNull());
    }

    @Test
    void aDeclinedCardIsAnErrorForTheClientSpanOnly() throws Exception {
        List<String> tree = SpanTree.render(checkout("4000-0000-0000-0002", 402), List.of());
        assertThat(tree).contains("POST /checkout [SERVER] UNSET", "  POST [CLIENT] ERROR");
    }

    @Test
    void anOutageIsAnErrorOnBothSides() throws Exception {
        List<String> tree = SpanTree.render(checkout("4000-0000-0000-0119", 502), List.of());
        assertThat(tree).contains("POST /checkout [SERVER] ERROR", "  POST [CLIENT] ERROR");
    }

    @Test
    void aBadRequestIsOneSpan() throws Exception {
        mvc.perform(post("/checkout").contentType(MediaType.APPLICATION_JSON).content("{\"items\":[]}"))
                .andExpect(status().isBadRequest());
        assertThat(SpanTree.render(EXPORTER.getFinishedSpanItems(), List.of("http.response.status_code")))
                .containsExactly("POST /checkout [SERVER] UNSET {http.response.status_code=400}");
    }

    @Test
    void health() throws Exception {
        mvc.perform(get("/healthz")).andExpect(status().isOk());
    }
}
