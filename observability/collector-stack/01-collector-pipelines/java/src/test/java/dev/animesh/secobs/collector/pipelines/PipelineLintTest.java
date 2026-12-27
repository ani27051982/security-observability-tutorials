/*
 * The Java lint gives the same findings as the Python one on the lesson's configs.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.collector.pipelines;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class PipelineLintTest {
    static final Path CONFIGS = Path.of("..", "configs");

    @Test
    void theGatewayAndTheSinkAreClean() throws Exception {
        assertThat(PipelineLint.lint(PipelineLint.load(CONFIGS.resolve("gateway.yaml")))).isEmpty();
        assertThat(PipelineLint.lint(PipelineLint.load(CONFIGS.resolve("vendor-sink.yaml")))).isEmpty();
        assertThat(PipelineLint.render(PipelineLint.load(CONFIGS.resolve("gateway.yaml")))).containsExactly(
                "traces: otlp -> memory_limiter -> filter/drop-health -> attributes/strip-secrets -> resource/org -> batch -> otlphttp/vendor, file/archive");
    }

    @Test
    void validButUnsafe() throws Exception {
        assertThat(PipelineLint.lint(PipelineLint.load(CONFIGS.resolve("broken/valid-but-unsafe.yaml")))).containsExactly(
                "traces: memory_limiter must be the first processor, not batch",
                "traces: exports outside (otlphttp/vendor) with no processor that removes data",
                "processor attributes/unused is defined but no pipeline uses it",
                "otlphttp/vendor: headers.authorization holds a literal credential; use ${env:...}",
                "otlphttp/vendor: TLS verification is off for https://otlp.vendor.example:4318",
                "pprof: listens on 0.0.0.0:1777; bind it to 127.0.0.1");
    }

    @Test
    void batchBeforeAFilterAndEmptyConfigs() throws Exception {
        Map<String, Object> cfg = Map.of(
                "processors", Map.of("batch", Map.of(), "filter/x", Map.of()),
                "service", Map.of("pipelines", Map.of("logs", Map.of("receivers", List.of("otlp"),
                        "processors", List.of("batch", "filter/x"), "exporters", List.of("debug")))));
        assertThat(PipelineLint.lint(cfg)).containsExactly(
                "logs: no memory_limiter; a traffic spike becomes an out-of-memory kill", "logs: batch runs before filter/x");
        Path empty = Files.createTempFile("empty", ".yaml");
        assertThat(PipelineLint.lint(PipelineLint.load(empty))).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({"${env:VENDOR_TOKEN}, false", "Bearer ${env:VENDOR_TOKEN}, false", "Bearer abc123, true",
            "abc${env:VENDOR_TOKEN}, true"})
    void aSchemeInFrontOfTheVariableIsNotALiteralCredential(String value, boolean literal) {
        List<String> found = PipelineLint.lint(Map.of("exporters", Map.of("otlphttp/x",
                Map.of("headers", Map.of("authorization", value)))));
        assertThat(found.stream().anyMatch(f -> f.contains("literal credential"))).isEqualTo(literal);
    }

    @ParameterizedTest
    @CsvSource({"https://otlp.vendor.example:4318, true", "${env:VENDOR_ENDPOINT}, true", "http://tempo:4318, false",
            "http://tempo.observability.svc:4318, false", "localhost:4317, false", "http://otel.internal, false",
            "https://${env:VENDOR_HOST}:4318/v1, true", "${env:REGION}.vendor.example:4317, true",
            "https://api.svcs.example:4318, true", "http://tempo.observability.svc.cluster.local:4318, false",
            "http://tempo:${env:TEMPO_PORT}, false"})
    void whatLeavesTheCluster(String endpoint, boolean external) {
        assertThat(PipelineLint.isExternal(endpoint)).isEqualTo(external);
        assertThat(PipelineLint.isExternal(null)).isFalse();
    }
}
