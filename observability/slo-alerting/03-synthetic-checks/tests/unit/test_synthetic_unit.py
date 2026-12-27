"""Unit tests: probes against the app under test in-process, the prober API, alert rules and routing.

Author: Animesh Kumar Dubey
"""

import time
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from slo_synthetic.checks import Check, Config, ProbeResult, load, probe_http, probe_journey, run
from slo_synthetic.metrics import ProberMetrics, probe_text
from slo_synthetic.prober import create_app
from slo_synthetic.target import create_app as create_target
from testkit import need, sh

LESSON = Path(__file__).resolve().parents[2]
BASE = "http://target.test"


@pytest.fixture()
def target():
    client = TestClient(create_target(), base_url=BASE)
    yield client
    client.close()


@pytest.fixture()
def config():
    return load(LESSON / "probes.yaml", BASE + "/")


def test_config_substitutes_the_target_and_validates_modules(config, tmp_path):
    assert [c.url for c in config.checks] == [f"{BASE}/healthz", BASE]
    assert config.check("orders-health").options == {"body_must_contain": '"status":"ok"'}
    with pytest.raises(KeyError):
        config.check("nope")
    bad = tmp_path / "p.yaml"
    bad.write_text("modules: {}\nchecks: [{name: x, module: tcp, url: x}]\n")
    with pytest.raises(ValueError, match="unknown module"):
        load(bad, BASE)


@pytest.mark.parametrize("mode, health, journey", [
    ("ok", (True, 200, ""), (True, 200, "")),
    ("down", (False, 503, "unexpected_status"), (False, 503, "create_failed")),
    ("wrong_body", (False, 200, "body_mismatch"), (False, 200, "body_mismatch")),
    ("read_fails", (True, 200, ""), (False, 404, "read_failed")),
])
def test_each_failure_mode_gets_its_own_reason(target, config, mode, health, journey):
    target.put("/chaos", json={"mode": mode})
    results = [run(target, config, c) for c in config.checks]
    assert [(r.success, r.status_code, r.reason) for r in results] == [health, journey]


def test_a_slow_journey_fails_even_though_every_answer_was_200(target, config):
    target.put("/chaos", json={"mode": "slow", "slow_ms": 120})
    fast_budget = {**config.modules["journey"], "slow_after_ms": 50}
    r = probe_journey(target, config.check("orders-journey"), fast_budget)
    assert (r.success, r.status_code, r.reason) == (False, 200, "slow") and r.duration_s >= 0.12


def _raising(exc):
    def handler(request):
        raise exc("boom", request=request)
    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.mark.parametrize("exc, reason", [(httpx.ReadTimeout, "timeout"), (httpx.ConnectError, "connection_failed")])
def test_network_failures_become_results_not_exceptions(config, exc, reason):
    for check in config.checks:
        r = run(_raising(exc), config, check)
        assert (r.success, r.status_code, r.reason) == (False, 0, reason)


def test_a_journey_answer_that_is_not_json_is_a_failure(config):
    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(201, text="<html>")))
    assert probe_journey(client, config.check("orders-journey"), config.modules["journey"]).reason == "connection_failed"


@pytest.mark.parametrize("answer, reason", [("[]", "body_mismatch"), ("null", "body_mismatch"),
                                            ('{"id": "1\\n2"}', "connection_failed")])
def test_an_unexpected_json_answer_does_not_stop_the_prober(config, answer, reason):
    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(201, text=answer)))
    assert run(client, config, config.check("orders-journey")).reason == reason
    prober = create_app(config, client=client, schedule=False)
    prober.state.probe_all()  # an exception here ends the schedule while /metrics keeps answering


def test_probe_text_uses_blackbox_exporter_names():
    text = probe_text(ProbeResult("c", False, 0.25, 503, "unexpected_status"))
    assert "probe_success 0\n" in text and "probe_duration_seconds 0.250000\n" in text
    assert "probe_http_status_code 503\n" in text


def test_prober_metrics_count_results_and_reasons():
    m = ProberMetrics(["a"])
    before = m.text().decode()
    assert 'synthetic_probes_total{check="a",result="failure"} 0.0' in before
    assert 'synthetic_probe_duration_seconds_bucket{check="a",le="1.0"} 0.0' in before
    m.record(ProbeResult("a", True, 0.1, 200))
    m.record(ProbeResult("a", False, 0.2, 503, "unexpected_status"))
    text = m.text().decode()
    assert 'synthetic_probes_total{check="a",result="success"} 1.0' in text
    assert 'synthetic_probe_failures_total{check="a",reason="unexpected_status"} 1.0' in text
    assert 'synthetic_probe_success{check="a"} 0.0' in text


def test_prober_api(target, config):
    prober = TestClient(create_app(config, client=target, schedule=False))
    assert prober.get("/healthz").json() == {"status": "ok"}
    assert "probe_success 1" in prober.get("/probe?target=orders-health").text
    assert prober.get("/probe?target=nope").status_code == 404
    target.put("/chaos", json={"mode": "down"})
    prober.app.state.probe_all()
    results = prober.get("/results").json()
    assert results["orders-health"]["reason"] == "unexpected_status"
    assert 'synthetic_probe_success{check="orders-journey"} 0.0' in prober.get("/metrics").text
    # Probes are marked synthetic and counted apart from real traffic.
    assert target.get("/traffic").json() == {"real": 0, "synthetic": 1}


def test_prober_schedule_runs_in_the_background(target, config):
    fast = Config(0.05, config.modules, config.checks)
    with TestClient(create_app(fast, client=target)) as prober:
        deadline = time.monotonic() + 5
        while len(prober.get("/results").json()) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert set(prober.get("/results").json()) == {"orders-health", "orders-journey"}


def test_target_validates_orders(target):
    assert target.post("/orders", json={"sku": "", "quantity": 1}).status_code == 422
    assert target.get("/orders/999").status_code == 404
    assert target.put("/chaos", json={"mode": "melt"}).status_code == 422


def test_check_with_an_unknown_prober_module_falls_back_to_http(target, config):
    check = replace(config.check("orders-health"), module="http_2xx")
    assert probe_http(target, check, config.modules["http_2xx"]).success
    assert Check("x", "http_2xx", BASE).options == {}


# -------------------------------------------------------------------- promtool and amtool
def test_alert_rules_pass_promtool():
    promtool = need("promtool")
    sh([promtool, "check", "rules", "synthetic-rules.yaml"], cwd=LESSON / "prometheus")
    assert "SUCCESS" in sh([promtool, "test", "rules", "synthetic-rules.test.yaml"], cwd=LESSON / "prometheus").stdout


ROUTES = [
    ({"alertname": "SyntheticCheckFailing", "severity": "page", "team": "orders"}, "orders-pager,incident-channel"),
    ({"alertname": "SyntheticSLOFastBurn", "severity": "page", "team": "orders"}, "orders-pager"),
    ({"alertname": "SyntheticCheckSlow", "severity": "ticket", "team": "orders"}, "orders-tickets"),
    ({"alertname": "ProberDown", "severity": "page", "team": "observability"}, "observability-pager"),
    ({"alertname": "Unowned", "severity": "warning"}, "catch-all-tickets"),
]


@pytest.mark.parametrize("labels, receivers", ROUTES)
def test_alertmanager_routes_each_alert_to_the_right_receivers(labels, receivers):
    amtool = need("amtool")
    cfg = LESSON / "alertmanager/alertmanager.yml"
    sh([amtool, "check-config", str(cfg)])
    args = [amtool, "config", "routes", "test", f"--config.file={cfg}", f"--verify.receivers={receivers}",
            *[f"{k}={v}" for k, v in labels.items()]]
    assert sh(args).stdout.strip() == receivers
