"""Unit tests: the SLI, budget and burn-rate arithmetic, the policy, and the app in-process.

Author: Animesh Kumar Dubey
"""

from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from slo_budget import policy, timeline, traffic
from slo_budget.__main__ import main
from slo_budget.app import create_app
from slo_budget.budget import Window, burn_rate, report
from slo_budget.model import SLO, Bucket, Request, bad_events, to_buckets
from testkit import need, sh

LESSON = Path(__file__).resolve().parents[2]
AVAIL = SLO("a", "availability", 0.999)
LATENCY = SLO("l", "latency", 0.99, threshold_ms=300)


def test_slo_validation():
    with pytest.raises(ValueError, match="unknown SLO kind"):
        SLO("x", "throughput", 0.99)
    with pytest.raises(ValueError, match="100% leaves no budget"):
        SLO("x", "availability", 1.0)
    with pytest.raises(ValueError, match="threshold_ms"):
        SLO("x", "latency", 0.99)
    assert AVAIL.budget_ratio == 0.001


def test_requests_fold_into_minute_buckets_and_probes_are_not_valid_events():
    reqs = [Request(0, 200, 10, "/orders/1"), Request(30, 503, 5, "/orders/2"), Request(59, 200, 900, "/orders/3"),
            Request(61, 404, 10, "/orders/4"), Request(62, 500, 1, "/healthz"), Request(63, 200, 1, "/metrics")]
    assert to_buckets(reqs, 300) == [Bucket(0, 3, 1, 1), Bucket(1, 1, 0, 0)]
    assert bad_events(AVAIL, Bucket(0, 3, 1, 1)) == 1 and bad_events(LATENCY, Bucket(0, 3, 2, 7)) == 7


def test_burn_rate_is_error_ratio_over_budget_ratio():
    assert burn_rate(1, 1000, AVAIL) == pytest.approx(1.0)
    assert burn_rate(144, 10_000, AVAIL) == pytest.approx(14.4)
    assert burn_rate(0, 0, AVAIL) == 0.0


def test_window_sums_clip_at_the_edges_and_fill_gaps():
    w = Window.of(AVAIL, [Bucket(10, 100, 1, 0), Bucket(12, 100, 3, 0)])
    assert w.sums(12, 60) == (200, 4)        # the window reaches back before the data
    assert w.sums(12, 1) == (100, 3)
    assert w.sums(11, 1) == (0, 0)           # minute 11 had no traffic
    assert w.sums(500, 5) == (0, 0)          # after the data
    assert w.sums(5, 5) == (0, 0)            # before the data
    assert Window.of(AVAIL, []).sums(0, 10) == (0, 0)


def test_report_numbers_on_a_hand_made_day():
    # 1,440 minutes of 1,000 requests; 2 errors a minute in the last hour, none before.
    buckets = [Bucket(m, 1000, 2 if m >= 1380 else 0, 0) for m in range(1440)]
    r = report(AVAIL, Window.of(AVAIL, buckets), 1439)
    assert r["events"] == 1_440_000 and r["bad"] == 120
    assert r["allowed_bad"] == 1440.0
    assert r["budget_consumed"] == pytest.approx(120 / 1440, abs=1e-6)
    assert r["burn_rates"]["1h"] == pytest.approx(2.0) and r["burn_rates"]["5m"] == pytest.approx(2.0)
    assert r["burn_rates"]["6h"] == pytest.approx(2 / 6, abs=1e-4)
    # remaining 91.67% of a 720-hour budget, burning at 1/3 the sustainable rate
    assert r["hours_to_exhaustion"] == pytest.approx((1 - 120 / 1440) * 720 * 3, abs=0.01)
    quiet = report(AVAIL, Window.of(AVAIL, [Bucket(0, 10, 0, 0)]), 0)
    assert quiet["hours_to_exhaustion"] is None and quiet["sli"] == 1.0
    empty = report(AVAIL, Window.of(AVAIL, []), 0)
    assert empty["sli"] == 1.0 and empty["budget_consumed"] == 0.0


def _report(remaining, burn_1h=0.0, burn_6h=0.0):
    return {"budget_remaining": remaining, "burn_rates": {"1h": burn_1h, "6h": burn_6h}}


@pytest.mark.parametrize("rep, decision", [
    (_report(0.9), "normal"),
    (_report(0.45), "caution"),
    (_report(0.9, burn_6h=6.0), "ticket"),
    (_report(0.2), "slow-down"),
    (_report(0.9, burn_1h=14.4), "page"),
    (_report(0.0, burn_1h=50), "freeze"),        # freeze wins over page: first match
])
def test_policy_first_matching_rule_wins(rep, decision):
    assert policy.load(LESSON / "budget-policy.yaml").decide(rep).decision == decision


def test_policy_rejects_unknown_conditions_and_a_missing_catch_all():
    doc = yaml.safe_load((LESSON / "budget-policy.yaml").read_text())
    bad = {**doc, "rules": [{"decision": "x", "action": "y", "when": {"burn_rate_2h_at_least": 1}}]}
    with pytest.raises(ValueError, match="unknown condition"):
        policy.parse(bad)
    with pytest.raises(ValueError, match="last rule"):
        policy.parse({**doc, "rules": doc["rules"][:-1]})
    empty = policy.Policy(slos=(), rules=())
    with pytest.raises(ValueError, match="no rule matched"):
        empty.decide(_report(1))
    with pytest.raises(KeyError):
        empty.slo("missing")


def test_generator_is_deterministic_and_hits_the_requested_rates():
    scenario = {"seed": 1, "days": 2, "baseline": {"error_ppm": 1000, "slow_ppm": 0}, "incidents": []}
    a, b = traffic.generate(scenario), traffic.generate(scenario)
    assert a == b and len(a) == 2880
    total, errors = sum(x.total for x in a), sum(x.errors for x in a)
    assert abs(errors / total - 0.001) < 0.00005
    assert traffic.requests_per_minute(0) == 500 and traffic.requests_per_minute(12 * 60) == 1100
    assert traffic.incident_minutes({"day": 1, "start": "01:30", "minutes": 3}) == range(1530, 1533)


def test_clock_formats_minutes():
    assert timeline.clock(38 * 1440 + 10 * 60 + 5) == "day 38 10:05"


def test_worked_example_runs(capsys):
    result = main()
    assert "orders-availability" in capsys.readouterr().out
    assert [c["decision"] for c in result["orders-availability"]["changes"]][-2:] == ["freeze", "slow-down"]


# -------------------------------------------------------------------------------------------- app
@pytest.fixture()
def client():
    return TestClient(create_app(error_every=4))


def test_app_counts_errors_and_excludes_probes(client):
    statuses = [client.get(f"/orders/{i}").status_code for i in range(1, 9)]
    assert statuses.count(500) == 2
    client.get("/healthz")
    metrics = client.get("/metrics").text
    assert 'orders_requests_total{outcome="error"} 2.0' in metrics
    assert 'orders_requests_total{outcome="ok"} 6.0' in metrics
    assert 'orders_request_duration_seconds_bucket{le="0.3",outcome="ok"} 6.0' in metrics
    live = client.get("/v1/budget/live").json()
    assert live["events"] == 8 and live["bad"] == 2          # /healthz and /metrics are not counted
    assert live["burn_rates"]["5m"] == pytest.approx(250.0)  # 25% errors against a 0.1% budget
    assert live["decision"] == "freeze"
    assert client.get("/v1/budget/live").json()["events"] == 8  # asking for the budget is not user traffic either


def test_a_crash_spends_the_error_budget():
    app = create_app(error_every=0)

    @app.get("/orders/{order_id}/invoice")
    def invoice(order_id: int):
        raise RuntimeError("template not found")

    client = TestClient(app, raise_server_exceptions=False)
    assert client.get("/orders/1").status_code == 200
    assert client.get("/orders/1/invoice").status_code == 500
    metrics = client.get("/metrics").text
    assert 'orders_requests_total{outcome="error"} 1.0' in metrics and 'orders_requests_total{outcome="ok"} 1.0' in metrics
    assert 'orders_request_duration_seconds_count{outcome="error"} 1.0' in metrics
    live = client.get("/v1/budget/live").json()
    assert (live["events"], live["bad"]) == (2, 1)


def test_metrics_export_both_outcomes_before_any_traffic():
    metrics = TestClient(create_app(error_every=0)).get("/metrics").text
    assert 'orders_requests_total{outcome="error"} 0.0' in metrics


def test_budget_endpoint_on_posted_request_data(client):
    reqs = [{"ts": 60 * i, "status": 200, "latency_ms": 450 if i % 10 == 0 else 20} for i in range(100)]
    r = client.post("/v1/budget", json={"slo": "orders-latency", "requests": reqs}).json()
    assert (r["events"], r["bad"]) == (100, 10) and r["decision"] == "freeze"
    r = client.post("/v1/budget", json={"slo": "orders-availability", "requests": reqs, "at": 60 * 99}).json()
    assert r["bad"] == 0 and r["decision"] == "normal" and r["action"] == "Ship as usual."


def test_budget_endpoint_rejects_bad_input(client):
    assert client.post("/v1/budget", json={"slo": "nope", "requests": [{"ts": 1, "status": 200, "latency_ms": 1}]}).status_code == 404
    only_probes = [{"ts": 1, "status": 200, "latency_ms": 1, "path": "/healthz"}]
    assert client.post("/v1/budget", json={"requests": only_probes}).status_code == 422
    assert client.post("/v1/budget", json={"requests": [{"ts": 1, "status": 999, "latency_ms": 1}]}).status_code == 422


def test_policy_endpoint_and_health(client):
    body = client.get("/v1/policy").json()
    assert [r["decision"] for r in body["rules"]][0] == "freeze"
    assert {s["name"] for s in body["slos"]} == {"orders-availability", "orders-latency"}
    assert client.get("/healthz").json() == {"status": "ok"}


# ------------------------------------------------------------------------------------- promtool
def test_recording_rules_pass_promtool():
    promtool = need("promtool")
    sh([promtool, "check", "rules", "slo-recording-rules.yaml"], cwd=LESSON / "prometheus")
    out = sh([promtool, "test", "rules", "slo-recording-rules.test.yaml"], cwd=LESSON / "prometheus").stdout
    assert "SUCCESS" in out
