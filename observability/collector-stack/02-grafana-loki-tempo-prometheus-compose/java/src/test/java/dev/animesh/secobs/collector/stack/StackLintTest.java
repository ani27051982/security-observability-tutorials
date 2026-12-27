/*
 * The stack in this lesson passes; a copy with the usual mistakes fails with one finding per mistake.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.collector.stack;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class StackLintTest {
    static final Path LESSON = Path.of("..");

    @Test
    void theStackPasses() throws Exception {
        assertThat(StackLint.lintStack(LESSON)).isEmpty();
    }

    @Test
    @SuppressWarnings("unchecked")
    void theUsualMistakesAreCaught() throws Exception {
        Map<String, Object> compose = StackLint.load(LESSON.resolve("compose.yaml"));
        Map<String, Object> services = (Map<String, Object>) compose.get("services");
        ((Map<String, Object>) services.get("tempo")).put("image", "grafana/tempo:latest");
        ((Map<String, Object>) services.get("loki")).put("ports", List.of("3100:3100"));
        Map<String, Object> env = (Map<String, Object>) ((Map<String, Object>) services.get("grafana")).get("environment");
        env.put("GF_AUTH_ANONYMOUS_ENABLED", "true");
        env.put("GF_SECURITY_ADMIN_PASSWORD", "admin");
        ((Map<String, Object>) services.get("prometheus")).put("volumes", List.of("./configs/missing.yaml:/p.yaml"));
        assertThat(StackLint.lintCompose(compose, LESSON)).containsExactly(
                "grafana: anonymous access is enabled",
                "grafana: admin password is not the labelled demo value",
                "loki: port '3100:3100' is published on every interface",
                "prometheus: mounted file ./configs/missing.yaml does not exist",
                "tempo: image 'grafana/tempo:latest' is not pinned to a release tag");
    }

    @ParameterizedTest
    @CsvSource({"grafana/loki:3.7.11, true", "prom/prometheus:v3.17.0, true", "grafana/loki:3, false",
            "grafana/loki:main, false", "registry.example:5000/grafana/loki, false",
            "loki@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, true"})
    void onlyAnExactReleaseOrADigestIsPinned(String image, boolean ok) {
        assertThat(StackLint.lintCompose(Map.of("services", Map.of("x", Map.of("image", image, "environment",
                Map.of("GF_SECURITY_ADMIN_PASSWORD", StackLint.DEMO_PASSWORD)))), LESSON).isEmpty()).isEqualTo(ok);
    }

    @Test
    void noPasswordMeansGrafanasOwnDefaultAdminAdmin() {
        assertThat(StackLint.lintCompose(Map.of("services", Map.of("g", Map.of("image", "grafana/grafana:13.3.3"))), LESSON))
                .containsExactly("g: admin password is not the labelled demo value");
    }

    @Test
    @SuppressWarnings("unchecked")
    void linksAndTargets() throws Exception {
        Map<String, Object> ds = StackLint.load(LESSON.resolve("configs/grafana/datasources.yaml"));
        assertThat(StackLint.links(ds)).hasSize(5).contains(new StackLint.Link("prometheus", "exemplar", "tempo"));
        List<Object> list = new ArrayList<>((List<Object>) ds.get("datasources"));
        list.removeIf(d -> "loki".equals(((Map<String, Object>) d).get("uid")));
        ds.put("datasources", list);
        assertThat(StackLint.lintDatasources(ds)).containsExactly("tempo: tracesToLogsV2 points at unknown datasource loki");
        Map<String, Object> otel = StackLint.load(LESSON.resolve("configs/otelcol.yaml"));
        Map<String, Object> exporters = new HashMap<>((Map<String, Object>) otel.get("exporters"));
        exporters.put("otlphttp/x", Map.of("endpoint", "jaeger:4318"));
        exporters.put("debug", null);
        otel.put("exporters", exporters);
        assertThat(StackLint.lintCollectorTargets(otel, StackLint.load(LESSON.resolve("compose.yaml"))))
                .containsExactly("exporter otlphttp/x sends to jaeger, which is not a service in the stack");
    }
}
