"""Unit tests: the committed dashboard is the generated one, its layout is sound, and every query names a metric
that exists.

Author: Animesh Kumar Dubey
"""
import copy
import json
from pathlib import Path

import yaml

from metrics_dashboards.__main__ import OUT, main
from metrics_dashboards.builder import Dashboard, Panel, red_overview
from metrics_dashboards.catalog import known_metrics
from metrics_dashboards.validate import metric_names, validate

LESSON = Path(__file__).resolve().parents[2]


def datasource_uid() -> str:
    return yaml.safe_load((LESSON / "provisioning/datasources/prometheus.yaml").read_text())["datasources"][0]["uid"]


def test_committed_dashboard_is_generated():
    assert OUT.read_text() == red_overview().to_json(), "run: make dashboards"
    assert main() == OUT


def test_generated_dashboard_validates():
    dashboard = red_overview().to_dict()
    assert validate(dashboard, known_metrics(), datasource_uid()) == []
    assert len(dashboard["panels"]) == 6 and dashboard["schemaVersion"] == 41
    assert {p["gridPos"]["y"] for p in dashboard["panels"]} == {0, 8, 16}


def test_waiting_threads_do_not_hide_the_timeouts():
    """``pending or rate(timeouts)`` shows only the left side: the pending gauge always exists, and for the same job."""
    panel = next(p for p in red_overview().to_dict()["panels"] if p["title"] == "Pool saturation and timeouts")
    queries = [t["expr"] for t in panel["targets"]]
    assert ["db_pool_connections_pending" in q for q in queries] == [True, False]
    assert ["db_pool_connections_timeout_total" in q for q in queries] == [False, True]
    assert [t["refId"] for t in panel["targets"]] == ["A", "B"]


def test_validator_catches_the_usual_breakage():
    good = red_overview().to_dict()
    broken = copy.deepcopy(good)
    broken["panels"][1]["id"] = 1
    broken["panels"][2]["gridPos"]["x"] = 6  # now spans columns 6 to 17 of row 8
    broken["panels"][3]["gridPos"]["w"] = 20  # columns 12 to 31: over panel 3 and past column 24
    broken["panels"][4]["targets"][0]["expr"] = "rate(http_requests_total{job=~\"$service\", pod=~\"${pod}\"}[5m])"
    broken["panels"][5]["datasource"] = {"type": "prometheus", "uid": "old-prom"}
    problems = validate(broken, known_metrics(), datasource_uid())
    assert "duplicate panel ids" in problems
    assert "panels 3 and 4 overlap" in problems
    assert "panel 4 is outside the 24-column grid" in problems
    assert "panel 5 (Pool utilization) queries unknown metric http_requests_total" in problems
    assert "panel 5 uses undefined variable $service" in problems and "panel 5 uses undefined variable $pod" in problems
    assert "panel 6 uses data source old-prom" in problems


def test_metric_name_extraction():
    assert metric_names('sum by (status) (rate(a_total{job=~"$job"}[$__rate_interval]))') == {"a_total"}
    assert metric_names("histogram_quantile(0.99, sum by (le) (rate(x_bucket[5m])))") == {"x_bucket"}
    assert metric_names("a / b or c") == {"a", "b", "c"}


def test_stat_thresholds_and_json_round_trip():
    d = Dashboard("u", "t", [Panel("p", "up", "stat", thresholds=[(1, "red")])]).to_dict()
    assert d["panels"][0]["fieldConfig"]["defaults"]["thresholds"]["steps"][-1] == {"color": "red", "value": 1}
    assert json.loads(red_overview().to_json())["uid"] == "red-overview"
