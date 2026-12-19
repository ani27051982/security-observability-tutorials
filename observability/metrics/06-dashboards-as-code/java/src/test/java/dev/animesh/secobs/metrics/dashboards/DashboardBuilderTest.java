/*
 * The Java builder's dashboard is the committed JSON, node for node; the grid has no overlaps.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.dashboards;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;

import org.junit.jupiter.api.Test;

import tools.jackson.databind.JsonNode;

class DashboardBuilderTest {

    @Test
    void sameDashboardAsTheCommittedFile() {
        JsonNode committed = DashboardBuilder.JSON.readTree(Path.of("../dashboards/red-overview.json").toFile());
        assertThat(DashboardBuilder.redOverview()).isEqualTo(committed);
    }

    @Test
    void gridHasNoOverlapsAndStaysInside24Columns() {
        Set<String> cells = new HashSet<>();
        for (JsonNode p : DashboardBuilder.redOverview().path("panels")) {
            JsonNode g = p.path("gridPos");
            assertThat(g.path("x").asInt() + g.path("w").asInt()).isLessThanOrEqualTo(24);
            for (int x = g.path("x").asInt(); x < g.path("x").asInt() + g.path("w").asInt(); x++) {
                for (int y = g.path("y").asInt(); y < g.path("y").asInt() + g.path("h").asInt(); y++) {
                    assertThat(cells.add(x + "," + y)).as("cell %d,%d", x, y).isTrue();
                }
            }
        }
    }

    @Test
    void mainPrintsTheDashboard() {
        PrintStream original = System.out;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        System.setOut(new PrintStream(out));
        try {
            DashboardBuilder.main(new String[0]);
        } finally {
            System.setOut(original);
        }
        assertThat(out.toString()).contains("\"uid\" : \"red-overview\"");
    }
}
