"""A small dashboard builder: panels as data, a fixed grid, one output format (Grafana's dashboard JSON).

Author: Animesh Kumar Dubey

Dashboards edited by hand in the UI drift, break when a metric is renamed, and cannot be reviewed. Built from code
they are diffable, reviewable and testable: ``validate()`` checks the layout and every query's metric names
against the metrics the services really expose (lesson 01's contract) and the recording rules (lesson 05).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

DATASOURCE = {"type": "prometheus", "uid": "prometheus"}  # the uid the provisioning file gives the data source
SCHEMA_VERSION = 41
WIDTH, HEIGHT, COLUMNS = 12, 8, 24


@dataclass
class Panel:
    title: str
    expr: str
    kind: str = "timeseries"  # or "stat"
    unit: str = "short"
    legend: str = ""
    thresholds: list[tuple[float, str]] = field(default_factory=list)
    more: list[tuple[str, str]] = field(default_factory=list)  # further queries in the same panel: (expr, legend)


@dataclass
class Dashboard:
    uid: str
    title: str
    panels: list[Panel]
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        panels = []
        for i, p in enumerate(self.panels):
            steps = [{"color": "green", "value": None}] + [{"color": c, "value": v} for v, c in p.thresholds]
            panels.append({
                "id": i + 1,
                "type": p.kind,
                "title": p.title,
                "datasource": DATASOURCE,
                "gridPos": {"x": (i % 2) * WIDTH, "y": (i // 2) * HEIGHT, "w": WIDTH, "h": HEIGHT},
                "fieldConfig": {"defaults": {"unit": p.unit, "thresholds": {"mode": "absolute", "steps": steps}},
                                "overrides": []},
                "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True}}
                if p.kind == "timeseries" else {"reduceOptions": {"calcs": ["lastNotNull"]}},
                "targets": [{"refId": chr(ord("A") + n), "datasource": DATASOURCE, "expr": expr, "legendFormat": legend or "__auto"}
                            for n, (expr, legend) in enumerate([(p.expr, p.legend), *p.more])],
            })
        return {
            "uid": self.uid, "title": self.title, "tags": self.tags, "schemaVersion": SCHEMA_VERSION, "version": 1,
            "editable": False, "time": {"from": "now-1h", "to": "now"}, "refresh": "30s",
            "templating": {"list": [{
                "name": "job", "label": "Service", "type": "query", "datasource": DATASOURCE,
                "query": {"query": "label_values(http_server_requests_seconds_count, job)", "refId": "job"},
                "includeAll": True, "multi": True, "current": {"text": "All", "value": "$__all"}, "refresh": 2}]},
            "panels": panels,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"


def red_overview() -> Dashboard:
    job = 'job=~"$job"'
    return Dashboard(uid="red-overview", title="Orders: RED and USE", tags=["generated", "red", "slo"], panels=[
        Panel("Request rate", f"sum(job:http_server_requests:rate1m{{{job}}})", "stat", "reqps"),
        Panel("Error ratio", f"max(job:http_server_requests_errors:ratio_rate1m{{{job}}})", "stat", "percentunit",
              thresholds=[(0.001, "orange"), (0.01, "red")]),
        Panel("Traffic by status", f"sum by (status) (rate(http_server_requests_seconds_count{{{job}}}[$__rate_interval]))",
              unit="reqps", legend="{{status}}"),
        Panel("p99 latency of successful requests",
              f'histogram_quantile(0.99, sum by (job, le) (rate(http_server_requests_seconds_bucket{{{job}, outcome="SUCCESS"}}[$__rate_interval])))',
              unit="s", legend="{{job}}"),
        Panel("Pool utilization", f"max by (job) (db_pool_connections_active{{{job}}} / db_pool_connections_max{{{job}}})",
              unit="percentunit", legend="{{job}}"),
        Panel("Pool saturation and timeouts",
              # two queries, not "a or b": "or" drops the right side for every job that the left side has
              f"max by (job) (db_pool_connections_pending{{{job}}})", legend="{{job}} waiting",
              more=[(f"sum by (job) (rate(db_pool_connections_timeout_total{{{job}}}[$__rate_interval]))", "{{job}} timeouts/s")]),
    ])
