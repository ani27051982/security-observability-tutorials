/*
 * The error budget policy from budget-policy.yaml: SLOs and ordered rules, first match wins.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.budget;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

public record BudgetPolicy(List<Slo> slos, List<Rule> rules) {

    static final Set<String> CONDITIONS = Set.of("budget_remaining_at_most", "budget_remaining_below",
            "burn_rate_1h_at_least", "burn_rate_6h_at_least");

    public record Rule(String decision, String action, Map<String, Double> when) {
        boolean matches(Budget.Report r) {
            for (Map.Entry<String, Double> c : when.entrySet()) {
                double v = c.getValue();
                boolean ok = switch (c.getKey()) {
                    case "budget_remaining_at_most" -> r.budgetRemaining() <= v;
                    case "budget_remaining_below" -> r.budgetRemaining() < v;
                    case "burn_rate_1h_at_least" -> r.burnRates().get("1h") >= v;
                    default -> r.burnRates().get("6h") >= v;
                };
                if (!ok) {
                    return false;
                }
            }
            return true;
        }
    }

    public Rule decide(Budget.Report report) {
        return rules.stream().filter(r -> r.matches(report)).findFirst()
                .orElseThrow(() -> new IllegalStateException("no rule matched"));
    }

    public Slo slo(String name) {
        return slos.stream().filter(s -> s.name().equals(name)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("unknown SLO " + name));
    }

    public static BudgetPolicy load(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            return parse(new Yaml(new SafeConstructor(new LoaderOptions())).load(in));
        }
    }

    @SuppressWarnings("unchecked")
    static BudgetPolicy parse(Map<String, Object> doc) {
        List<Rule> rules = new ArrayList<>();
        for (Map<String, Object> r : (List<Map<String, Object>>) doc.get("rules")) {
            Map<String, Object> when = r.get("when") == null ? Map.of() : (Map<String, Object>) r.get("when");
            for (String k : when.keySet()) {
                if (!CONDITIONS.contains(k)) {
                    throw new IllegalArgumentException("unknown condition " + k + " in rule " + r.get("decision"));
                }
            }
            Map<String, Double> numeric = new java.util.LinkedHashMap<>();
            when.forEach((k, v) -> numeric.put(k, ((Number) v).doubleValue()));
            rules.add(new Rule((String) r.get("decision"), (String) r.get("action"), numeric));
        }
        if (rules.isEmpty() || !rules.get(rules.size() - 1).when().isEmpty()) {
            throw new IllegalArgumentException("the last rule must have no conditions");
        }
        List<Slo> slos = new ArrayList<>();
        for (Map<String, Object> s : (List<Map<String, Object>>) doc.get("slos")) {
            Number threshold = (Number) s.get("threshold_ms");
            slos.add(new Slo((String) s.get("name"), (String) s.get("kind"), ((Number) s.get("target")).doubleValue(),
                    ((Number) s.getOrDefault("window_days", 30)).intValue(),
                    threshold == null ? null : threshold.doubleValue()));
        }
        return new BudgetPolicy(List.copyOf(slos), List.copyOf(rules));
    }
}
