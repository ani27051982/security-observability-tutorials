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

    public record Panel(String title, String expr, String kind, String unit, String legend, List<Threshold> thresholds) {
        static Panel series(String title, String expr, String unit, String legend) {
            return new Panel(title, expr, "timeseries", unit, legend, List.of());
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
            ObjectNode target = n.putArray("targets").addObject().put("refId", "A").put("expr", p.expr())
                    .put("legendFormat", p.legend().isEmpty() ? "__auto" : p.legend());
            target.set("datasource", datasource());
        }
        return d;
    }

    public static ObjectNode redOverview() {
        String job = "job=~\"$job\"";
        return build("red-overview", "Orders: RED and USE", List.of("generated", "red", "slo"), List.of(
                new Panel("Request rate", "sum(job:http_server_requests:rate1m{" + job + "})", "stat", "reqps", "", List.of()),
                new Panel("Error ratio", "max(job:http_server_requests_errors:ratio_rate1m{" + job + "})", "stat",
                        "percentunit", "", List.of(new Threshold(0.001, "orange"), new Threshold(0.01, "red"))),
                Panel.series("Traffic by status",
                        "sum by (status) (rate(http_server_requests_seconds_count{" + job + "}[$__rate_interval]))", "reqps", "{{status}}"),
                Panel.series("p99 latency of successful requests", "histogram_quantile(0.99, sum by (job, le) "
                        + "(rate(http_server_requests_seconds_bucket{" + job + ", outcome=\"SUCCESS\"}[$__rate_interval])))", "s", "{{job}}"),
                Panel.series("Pool utilization", "max by (job) (db_pool_connections_active{" + job
                        + "} / db_pool_connections_max{" + job + "})", "percentunit", "{{job}}"),
                Panel.series("Pool saturation and timeouts", "max by (job) (db_pool_connections_pending{" + job
                        + "}) or sum by (job) (rate(db_pool_connections_timeout_total{" + job + "}[$__rate_interval]))", "short", "{{job}}")));
    }

    public static void main(String[] args) {
        System.out.println(JSON.writerWithDefaultPrettyPrinter().writeValueAsString(redOverview()));
    }
}
