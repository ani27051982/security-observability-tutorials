/*
 * The Java generator and simulator produce exactly what the Python version committed and recorded.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.burnrate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

class BurnRateRulesTest {

    static final Path LESSON = Path.of("..");
    static final Path GOLDEN = LESSON.resolve("tests/regression/golden");
    static final JsonMapper JSON = JsonMapper.builder().build();

    static Spec spec() throws Exception {
        return Spec.load(LESSON.resolve("slo-spec.yaml"));
    }

    @Test
    void renderedRulesEqualTheCommittedFileAndTheScaledGolden() throws Exception {
        assertThat(BurnRateRules.render(spec(), 1))
                .isEqualTo(Files.readString(LESSON.resolve("prometheus/slo-burn-rate-rules.yaml")));
        assertThat(BurnRateRules.render(spec(), 60)).isEqualTo(Files.readString(GOLDEN.resolve("rules_scale60.yaml")));
        assertThatThrownBy(() -> BurnRateRules.render(spec(), 7)).hasMessageContaining("does not divide");
    }

    @Test
    void durationsNumbersAndValidation() throws Exception {
        assertThat(Spec.seconds("6h")).isEqualTo(21600);
        assertThat(Spec.duration(90)).isEqualTo("90s");
        assertThat(Spec.duration(86400)).isEqualTo("1d");
        assertThat(Spec.number(6.0)).isEqualTo("6");
        assertThatThrownBy(() -> Spec.seconds("1h30m")).hasMessageContaining("bad duration");
        assertThatThrownBy(() -> Spec.duration(0)).hasMessageContaining("positive");
        assertThat(spec().budgetSpentAtThreshold(spec().alerts().get(0))).isCloseTo(0.02, org.assertj.core.data.Offset.offset(1e-12));
        Map<String, Object> bad = new LinkedHashMap<>();
        bad.put("service", "s");
        bad.put("slo", Map.of("name", "x", "target", 0.99, "errors", "e", "total", "t"));
        bad.put("alerts", List.of(Map.of("name", "A", "severity", "page", "long", "1h", "short", "2h",
                "burn_rate", 1, "for", "1m")));
        assertThatThrownBy(() -> Spec.parse(bad)).hasMessageContaining("shorter");
    }

    @Test
    void detectionTableEqualsThePythonGolden() throws Exception {
        JsonNode golden = JSON.readTree(GOLDEN.resolve("detection_table.json").toFile());
        List<JsonNode> actual = new ArrayList<>();
        for (JsonNode row : golden) {
            actual.add(JSON.readTree(JSON.writeValueAsString(
                    Simulator.detection(spec(), row.get("burn_rate").asDouble(), 3 * 1440))));
        }
        for (int i = 0; i < actual.size(); i++) {
            JsonNode expected = golden.get(i);
            JsonNode got = actual.get(i);
            assertThat(got.get("budget_gone_in_hours").asDouble()).isEqualTo(expected.get("budget_gone_in_hours").asDouble());
            for (String alert : List.of("ErrorBudgetFastBurn", "ErrorBudgetSlowBurn")) {
                assertThat(got.get(alert)).as("burn " + expected.get("burn_rate") + " " + alert).isEqualTo(expected.get(alert));
            }
        }
    }

    @Test
    void outageResetEqualsThePythonGolden() throws Exception {
        JsonNode golden = JSON.readTree(GOLDEN.resolve("outage_reset.json").toFile());
        for (int minutes : new int[] {5, 20, 60}) {
            JsonNode got = JSON.readTree(JSON.writeValueAsString(Simulator.outageReset(spec(), minutes)));
            assertThat(got).isEqualTo(golden.get(minutes + " min outage"));
        }
    }

    @Test
    void onBudgetTrafficNeverPages() throws Exception {
        Spec s = spec();
        double[] steady = Simulator.constant(s.budgetRatio(), 480);
        for (Spec.Alert a : s.alerts()) {
            assertThat(Simulator.simulate(s, a, steady, true).firstFiring()).isNull();
        }
    }
}
