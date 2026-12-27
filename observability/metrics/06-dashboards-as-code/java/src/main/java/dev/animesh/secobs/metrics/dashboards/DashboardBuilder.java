/*
 * Builds the "Orders: RED and USE" Grafana dashboard as a Jackson tree: the same panels, grid and queries as
 * metrics_dashboards/builder.py. main() prints it; the test compares it with dashboards/red-overview.json.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.dashboards;

import java.util.List;

import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

public final class DashboardBuilder {

    public record Threshold(double value, String color) {
    }

    public record Query(String expr, String legend) {
    }

    public record Panel(String title, List<Query> queries, String kind, String unit, List<Threshold> thresholds) {
        static Panel series(String title, String unit, Query... queries) {
            return new Panel(title, List.of(queries), "timeseries", unit, List.of());
        }

        static Panel stat(String title, String unit, String expr, Threshold... thresholds) {
            return new Panel(title, List.of(new Query(expr, "")), "stat", unit, List.of(thresholds));
        }
    }

    static final JsonMapper JSON = JsonMapper.builder().build();
    static final int WIDTH = 12;
    static final int HEIGHT = 8;

    private DashboardBuilder() {
    }

    static ObjectNode datasource() {
        return JSON.createObjectNode().put("type", "prometheus").put("uid", "prometheus");
    }

    public static ObjectNode build(String uid, String title, List<String> tags, List<Panel> panels) {
        ObjectNode d = JSON.createObjectNode().put("uid", uid).put("title", title).put("schemaVersion", 41)
                .put("version", 1).put("editable", false).put("refresh", "30s");
        ArrayNode tagArray = d.putArray("tags");
        tags.forEach(tagArray::add);
        d.putObject("time").put("from", "now-1h").put("to", "now");
        ObjectNode variable = d.putObject("templating").putArray("list").addObject().put("name", "job")
                .put("label", "Service").put("type", "query").put("includeAll", true).put("multi", true).put("refresh", 2);
        variable.set("datasource", datasource());
        variable.putObject("query").put("query", "label_values(http_server_requests_seconds_count, job)").put("refId", "job");
        variable.putObject("current").put("text", "All").put("value", "$__all");
        ArrayNode out = d.putArray("panels");
        for (int i = 0; i < panels.size(); i++) {
            Panel p = panels.get(i);
            ObjectNode n = out.addObject().put("id", i + 1).put("type", p.kind()).put("title", p.title());
            n.set("datasource", datasource());
            n.putObject("gridPos").put("x", (i % 2) * WIDTH).put("y", (i / 2) * HEIGHT).put("w", WIDTH).put("h", HEIGHT);
            ObjectNode defaults = n.putObject("fieldConfig").putObject("defaults").put("unit", p.unit());
            ((ObjectNode) n.get("fieldConfig")).putArray("overrides");
            ObjectNode thresholds = defaults.putObject("thresholds").put("mode", "absolute");
            ArrayNode steps = thresholds.putArray("steps");
            steps.addObject().put("color", "green").putNull("value");
            p.thresholds().forEach(t -> steps.addObject().put("color", t.color()).put("value", t.value()));
            if ("timeseries".equals(p.kind())) {
                n.putObject("options").putObject("legend").put("displayMode", "list").put("placement", "bottom")
                        .put("showLegend", true);
            } else {
                n.putObject("options").putObject("reduceOptions").putArray("calcs").add("lastNotNull");
            }
            ArrayNode targets = n.putArray("targets");
            for (Query q : p.queries()) {
                targets.addObject().put("refId", String.valueOf((char) ('A' + targets.size() - 1))).put("expr", q.expr())
                        .put("legendFormat", q.legend().isEmpty() ? "__auto" : q.legend()).set("datasource", datasource());
            }
        }
        return d;
    }

    public static ObjectNode redOverview() {
        String job = "job=~\"$job\"";
        return build("red-overview", "Orders: RED and USE", List.of("generated", "red", "slo"), List.of(
                Panel.stat("Request rate", "reqps", "sum(job:http_server_requests:rate1m{" + job + "})"),
                Panel.stat("Error ratio", "percentunit", "max(job:http_server_requests_errors:ratio_rate1m{" + job + "})",
                        new Threshold(0.001, "orange"), new Threshold(0.01, "red")),
                Panel.series("Traffic by status", "reqps", new Query("sum by (status) (rate(http_server_requests_seconds_count{"
                        + job + "}[$__rate_interval]))", "{{status}}")),
                Panel.series("p99 latency of successful requests", "s", new Query("histogram_quantile(0.99, sum by (job, le) "
                        + "(rate(http_server_requests_seconds_bucket{" + job + ", outcome=\"SUCCESS\"}[$__rate_interval])))", "{{job}}")),
                Panel.series("Pool utilization", "percentunit", new Query("max by (job) (db_pool_connections_active{" + job
                        + "} / db_pool_connections_max{" + job + "})", "{{job}}")),
                // two queries, not "a or b": "or" drops the right side for every job that the left side has
                Panel.series("Pool saturation and timeouts", "short",
                        new Query("max by (job) (db_pool_connections_pending{" + job + "})", "{{job}} waiting"),
                        new Query("sum by (job) (rate(db_pool_connections_timeout_total{" + job + "}[$__rate_interval]))",
                                "{{job}} timeouts/s"))));
    }

    public static void main(String[] args) {
        System.out.println(JSON.writerWithDefaultPrettyPrinter().writeValueAsString(redOverview()));
    }
}
