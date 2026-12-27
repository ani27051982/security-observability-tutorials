/*
 * Every failure mode gets its own reason, network failures become results, and the metrics text
 * uses the blackbox exporter's names; the verdicts must equal the Python golden file.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.synthetic;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

class ProberTest {

    static final Path LESSON = Path.of("..");

    static Prober prober(String target) throws Exception {
        return new Prober(HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(1)).build(),
                ProbeConfig.load(LESSON.resolve("probes.yaml"), target + "/"));
    }

    @Test
    void verdictsPerFailureModeEqualThePythonGolden() throws Exception {
        JsonNode golden = JsonMapper.builder().build()
                .readTree(LESSON.resolve("tests/regression/golden/verdicts.json").toFile());
        try (StubTarget target = new StubTarget()) {
            Prober p = prober(target.base());
            for (String mode : List.of("ok", "down", "wrong_body", "read_fails")) {
                target.mode = mode;
                for (ProbeConfig.Check c : p.config().checks()) {
                    Prober.Result r = p.run(c);
                    JsonNode want = golden.get(mode).get(c.name());
                    assertThat(r.success()).as(mode + " " + c.name()).isEqualTo(want.get("success").asBoolean());
                    assertThat(r.statusCode()).as(mode + " " + c.name()).isEqualTo(want.get("status_code").asInt());
                    assertThat(r.reason()).as(mode + " " + c.name()).isEqualTo(want.get("reason").asString());
                }
            }
        }
    }

    @Test
    void slowJourneysAndMissingIdsFail() throws Exception {
        try (StubTarget target = new StubTarget()) {
            Prober p = prober(target.base());
            ProbeConfig.Check journey = p.config().check("orders-journey");
            target.slowMs = 120;
            Prober.Result slow = p.journey(journey, Map.of("slow_after_ms", 50, "timeout_s", 3), System.nanoTime());
            assertThat(slow.reason()).isEqualTo("slow");
            assertThat(slow.statusCode()).isEqualTo(200);
            target.slowMs = 0;
            target.mode = "no_id";
            assertThat(p.run(journey).reason()).isEqualTo("connection_failed");
        }
    }

    @Test
    void networkFailuresBecomeResults() throws Exception {
        Prober p;
        try (StubTarget target = new StubTarget()) {
            p = prober(target.base());
        }
        for (ProbeConfig.Check c : p.config().checks()) {
            Prober.Result r = p.run(c);
            assertThat(r.success()).isFalse();
            assertThat(r.reason()).isEqualTo("connection_failed");
        }
        try (StubTarget target = new StubTarget()) {
            target.slowMs = 1500;
            ProbeConfig cfg = prober(target.base()).config();
            Prober t = new Prober(HttpClient.newHttpClient(), new ProbeConfig(15,
                    Map.of("journey", Map.of("timeout_s", 0.2), "http_2xx", Map.of()), cfg.checks()));
            Prober.Result r = t.run(cfg.check("orders-journey"));
            assertThat(r.reason()).isEqualTo("timeout");
        }
    }

    @Test
    void anInterruptedProbeIsAFailure() throws Exception {
        try (StubTarget target = new StubTarget()) {
            Prober p = prober(target.base());
            Thread.currentThread().interrupt();
            Prober.Result r = p.run(p.config().check("orders-health"));
            assertThat(Thread.interrupted()).isTrue();
            assertThat(r.success()).isFalse();
        }
    }

    @Test
    void configValidation(@org.junit.jupiter.api.io.TempDir Path tmp) throws Exception {
        Path bad = tmp.resolve("p.yaml");
        Files.writeString(bad, "modules: {}\nchecks: [{name: x, module: tcp, url: x}]\n");
        assertThatThrownBy(() -> ProbeConfig.load(bad, "http://t")).hasMessageContaining("unknown module");
        assertThatThrownBy(() -> prober("http://t").config().check("nope")).hasMessageContaining("unknown check");
        assertThat(prober("http://t").config().intervalS()).isEqualTo(15.0);
    }

    @Test
    void metricsTextUsesBlackboxNamesAndCountsResults() {
        Prober.Result bad = new Prober.Result("a", false, 0.25, 503, "unexpected_status");
        assertThat(ProberMetrics.probeText(bad)).contains("probe_success 0\n", "probe_duration_seconds 0.250000\n",
                "probe_http_status_code 503\n");
        ProberMetrics m = new ProberMetrics(List.of("a"));
        assertThat(m.text()).contains("synthetic_probes_total{check=\"a\",result=\"failure\"} 0");
        m.record(new Prober.Result("a", true, 0.1, 200, ""));
        m.record(bad);
        assertThat(m.text()).contains("synthetic_probes_total{check=\"a\",result=\"success\"} 1",
                "synthetic_probe_failures_total{check=\"a\",reason=\"unexpected_status\"} 1",
                "synthetic_probe_success{check=\"a\"} 0");
        assertThat(m.results()).containsKey("a");
        // SyntheticCheckSlow reads this histogram: buckets are cumulative.
        assertThat(m.text()).contains("synthetic_probe_duration_seconds_bucket{check=\"a\",le=\"0.05\"} 0\n",
                "synthetic_probe_duration_seconds_bucket{check=\"a\",le=\"0.1\"} 1\n",
                "synthetic_probe_duration_seconds_bucket{check=\"a\",le=\"0.25\"} 2\n",
                "synthetic_probe_duration_seconds_bucket{check=\"a\",le=\"+Inf\"} 2\n",
                "synthetic_probe_duration_seconds_sum{check=\"a\"} 0.35\n",
                "synthetic_probe_duration_seconds_count{check=\"a\"} 2\n");
    }
}
