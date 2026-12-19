/*
 * The policy's rules, and parity with Python: the Java replay of scenario.yaml must give the
 * same reports and the same decision changes as tests/regression/golden/ (written by Python).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.budget;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

class PolicyAndParityTest {

    static final Path LESSON = Path.of("..");
    static final JsonMapper JSON = JsonMapper.builder().build();

    static Budget.Report report(double remaining, double burn1h, double burn6h) {
        return new Budget.Report("x", 1, 0, 1, 1, 1 - remaining, remaining,
                Map.of("1h", burn1h, "6h", burn6h), null);
    }

    @Test
    void firstMatchingRuleWins() throws Exception {
        BudgetPolicy p = BudgetPolicy.load(LESSON.resolve("budget-policy.yaml"));
        assertThat(p.decide(report(0.9, 0, 0)).decision()).isEqualTo("normal");
        assertThat(p.decide(report(0.45, 0, 0)).decision()).isEqualTo("caution");
        assertThat(p.decide(report(0.9, 0, 6)).decision()).isEqualTo("ticket");
        assertThat(p.decide(report(0.2, 0, 0)).decision()).isEqualTo("slow-down");
        assertThat(p.decide(report(0.9, 14.4, 0)).decision()).isEqualTo("page");
        assertThat(p.decide(report(0.0, 50, 0)).decision()).isEqualTo("freeze");
        assertThatThrownBy(() -> p.slo("missing")).hasMessageContaining("unknown SLO");
    }

    @Test
    void policyRejectsUnknownConditionsAndAMissingCatchAll() {
        Map<String, Object> slo = Map.of("name", "a", "kind", "availability", "target", 0.999);
        assertThatThrownBy(() -> BudgetPolicy.parse(Map.of("slos", List.of(slo), "rules",
                List.of(Map.of("decision", "x", "action", "y", "when", Map.of("burn_rate_2h_at_least", 1))))))
                .hasMessageContaining("unknown condition");
        assertThatThrownBy(() -> BudgetPolicy.parse(Map.of("slos", List.of(slo), "rules",
                List.of(Map.of("decision", "x", "action", "y", "when", Map.of("burn_rate_1h_at_least", 1))))))
                .hasMessageContaining("last rule");
        BudgetPolicy empty = new BudgetPolicy(List.of(), List.of());
        assertThatThrownBy(() -> empty.decide(report(1, 0, 0))).hasMessageContaining("no rule matched");
    }

    @Test
    void javaReportsEqualThePythonGoldenFile() throws Exception {
        BudgetPolicy p = BudgetPolicy.load(LESSON.resolve("budget-policy.yaml"));
        List<Bucket> buckets = Traffic.generate(Traffic.load(LESSON.resolve("scenario.yaml")));
        JsonNode golden = JSON.readTree(LESSON.resolve("tests/regression/golden/reports.json").toFile());
        Map<String, Integer> moments = new LinkedHashMap<>();
        moments.put("before the bad deploy", 38 * 1440 + 599);
        moments.put("20 minutes into it", 38 * 1440 + 619);
        moments.put("end of the leak", 50 * 1440 + 1439);
        moments.put("after the outage", 56 * 1440 + 629);
        moments.put("last minute", 75 * 1440 - 1);
        for (Slo slo : p.slos()) {
            Budget budget = new Budget(slo, buckets);
            for (Map.Entry<String, Integer> m : moments.entrySet()) {
                JsonNode expected = golden.get(slo.name()).get(m.getKey());
                JsonNode actual = JSON.readTree(JSON.writeValueAsString(budget.report(m.getValue()).toMap(slo.target())));
                assertThat(actual).as(slo.name() + " " + m.getKey()).isEqualTo(expected);
            }
        }
    }

    @Test
    void javaDecisionChangesEqualThePythonGoldenFile() throws Exception {
        BudgetPolicy p = BudgetPolicy.load(LESSON.resolve("budget-policy.yaml"));
        List<Bucket> buckets = Traffic.generate(Traffic.load(LESSON.resolve("scenario.yaml")));
        JsonNode golden = JSON.readTree(LESSON.resolve("tests/regression/golden/policy_timeline.json").toFile());
        for (Slo slo : p.slos()) {
            Budget budget = new Budget(slo, buckets);
            List<String> changes = new ArrayList<>();
            String previous = null;
            for (int m = 30 * 1440 + 4; m < buckets.size(); m += 5) {
                String d = p.decide(budget.report(m)).decision();
                if (!d.equals(previous)) {
                    changes.add(clock(m + 1) + " " + d);
                    previous = d;
                }
            }
            List<String> expected = new ArrayList<>();
            golden.get(slo.name()).get("changes")
                    .forEach(c -> expected.add(c.get("at").asString() + " " + c.get("decision").asString()));
            assertThat(changes).as(slo.name()).isEqualTo(expected);
        }
    }

    static String clock(int minute) {
        return String.format("day %d %02d:%02d", minute / 1440, minute % 1440 / 60, minute % 60);
    }
}
