/*
 * The Java generator produces the same rules, value for value, as the committed file the Python generator wrote.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.promql;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.yaml.snakeyaml.Yaml;

class SloRulesTest {

    @Test
    void sameRulesAsTheCommittedFile() throws Exception {
        Object committed = new Yaml().load(Files.readString(Path.of("../rules/slo-rules.yml")));
        Map<String, Object> generated = SloRules.generate(SloRules.ORDERS, "2m", "15m");
        Object reloaded = new Yaml().load(SloRules.toYaml(generated));
        assertThat(reloaded).isEqualTo(committed);
    }

    @Test
    void budgetsAndMain() {
        assertThat(new SloRules.Slo("x", "j", 0.999).budget()).isEqualTo(0.001);
        assertThat(new SloRules.Slo("x", "j", 0.9995).budget()).isEqualTo(0.0005);
        assertThat(SloRules.generate(new SloRules.Slo("x", "j", 0.9995), "2m", "15m").toString()).contains("its 99.95% availability");
        PrintStream original = System.out;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        System.setOut(new PrintStream(out));
        try {
            SloRules.main(new String[0]);
        } finally {
            System.setOut(original);
        }
        assertThat(out.toString()).contains("alert: OrdersAvailabilityErrorBudgetBurnFast").contains("for: 2m");
    }
}
