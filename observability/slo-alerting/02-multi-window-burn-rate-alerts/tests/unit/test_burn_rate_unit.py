"""Unit tests: the spec, the generated rules (committed file and promtool), the simulator, the app.

Author: Animesh Kumar Dubey
"""

from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from slo_burnrate import __main__ as cli
from slo_burnrate.app import create_app
from slo_burnrate.rules import render, windows
from slo_burnrate.simulate import constant_burn, detection_table, outage_reset, simulate
from slo_burnrate.spec import duration, load, number, parse, seconds
from testkit import need, sh

LESSON = Path(__file__).resolve().parents[2]
SPEC = load(LESSON / "slo-spec.yaml")
FAST, SLOW = SPEC.alerts


def test_durations_and_numbers():
    assert [seconds(d) for d in ("5m", "1h", "6h", "30s", "2d")] == [300, 3600, 21600, 30, 172800]
    assert [duration(s) for s in (300, 3600, 21600, 30, 90, 86400)] == ["5m", "1h", "6h", "30s", "90s", "1d"]
    with pytest.raises(ValueError):
        seconds("1h30m")
    with pytest.raises(ValueError):
        duration(0)
    assert (number(14.4), number(6.0), number(0.999)) == ("14.4", "6", "0.999")


def test_spec_values_and_validation():
    assert (FAST.long, FAST.short, FAST.burn_rate, FAST.for_) == (3600, 300, 14.4, 120)
    assert SPEC.budget_spent_at_threshold(FAST) == pytest.approx(0.02)   # 2% of the budget in 1h
    assert SPEC.budget_spent_at_threshold(SLOW) == pytest.approx(0.05)   # 5% in 6h
    doc = yaml.safe_load((LESSON / "slo-spec.yaml").read_text())
    doc["alerts"][0]["short"] = "2h"
    with pytest.raises(ValueError, match="shorter"):
        parse(doc)


def test_committed_rules_are_the_generated_rules():
    assert (LESSON / "prometheus/slo-burn-rate-rules.yaml").read_text() == render(SPEC)


def test_scaled_rules_divide_every_window_and_for():
    rules = yaml.safe_load(render(SPEC, scale=60))["groups"][0]["rules"]
    assert [r["record"] for r in rules if "record" in r] == [
        "slo:sli_error:ratio_rate5s", "slo:sli_error:ratio_rate30s", "slo:sli_error:ratio_rate1m",
        "slo:sli_error:ratio_rate6m"]
    alerts = {r["alert"]: r for r in rules if "alert" in r}
    assert alerts["ErrorBudgetFastBurn"]["for"] == "2s" and alerts["ErrorBudgetSlowBurn"]["for"] == "15s"
    with pytest.raises(ValueError, match="does not divide"):
        render(SPEC, scale=7)
    assert windows(SPEC) == [300, 1800, 3600, 21600]


def test_rules_pass_promtool_check_and_unit_tests():
    promtool = need("promtool")
    sh([promtool, "check", "rules", "slo-burn-rate-rules.yaml"], cwd=LESSON / "prometheus")
    assert "SUCCESS" in sh([promtool, "test", "rules", "slo-burn-rate-rules.test.yaml"], cwd=LESSON / "prometheus").stdout


# ------------------------------------------------------------------------------ the simulator
# The same four cases as prometheus/slo-burn-rate-rules.test.yaml; the simulator must agree with
# what promtool asserts about a real Prometheus.
BASE = 0.1 * SPEC.budget_ratio
ONSET = 420


def _firing_at(alert, ratios, minute):
    o = simulate(SPEC, alert, ratios)
    return o.first_firing is not None and o.first_firing <= minute and (o.resolved is None or minute < o.resolved)


def test_simulator_agrees_with_promtool_on_fast_burn():
    ratios = [BASE] * ONSET + [0.02] * 120
    assert not _firing_at(FAST, ratios, ONSET + 40) and _firing_at(FAST, ratios, ONSET + 50)
    assert not _firing_at(SLOW, ratios, ONSET + 50)


def test_simulator_agrees_with_promtool_on_slow_burn():
    ratios = [BASE] * ONSET + [0.008] * 360
    assert not _firing_at(SLOW, ratios, ONSET + 260) and _firing_at(SLOW, ratios, ONSET + 300)
    assert simulate(SPEC, FAST, ratios).first_firing is None


def test_simulator_agrees_with_promtool_on_a_short_outage():
    ratios = [BASE] * ONSET + [1.0] * 5 + [BASE] * 60
    assert _firing_at(FAST, ratios, ONSET + 4) and not _firing_at(FAST, ratios, ONSET + 12)
    assert _firing_at(SLOW, ratios, ONSET + 20) and not _firing_at(SLOW, ratios, ONSET + 40)


def test_on_budget_traffic_never_pages():
    ratios = [SPEC.budget_ratio] * 480
    assert simulate(SPEC, FAST, ratios).first_firing is None and simulate(SPEC, SLOW, ratios).first_firing is None


def test_detection_time_follows_window_times_threshold_over_burn():
    row = detection_table(SPEC, [20])[0]
    # 60 x 14.4 / 20 = 43.2 minutes on the long window (44 with the baseline), plus for: 2m
    assert row["ErrorBudgetFastBurn"] == {"minutes": 46, "budget_spent_pct": 2.13}
    assert detection_table(SPEC, [1])[0]["ErrorBudgetSlowBurn"] is None
    assert constant_burn(SPEC, 2, 2, 1, baseline_burn=1) == pytest.approx([0.001, 0.001, 0.002])


def test_short_window_resets_the_page_after_recovery():
    r = outage_reset(SPEC, 20)
    assert r["ErrorBudgetFastBurn (multi-window)"]["still_firing_after_recovery_min"] < 5
    assert r["ErrorBudgetFastBurn (long window only)"]["still_firing_after_recovery_min"] > 55


def test_main_writes_the_rules(capsys, monkeypatch, tmp_path):
    (tmp_path / "prometheus").mkdir()
    (tmp_path / "slo-spec.yaml").write_text((LESSON / "slo-spec.yaml").read_text())
    monkeypatch.setattr(cli, "LESSON", tmp_path)
    cli.main()
    assert (tmp_path / "prometheus/slo-burn-rate-rules.yaml").read_text() == render(SPEC)
    assert '"burn_rate": 20' in capsys.readouterr().out


# ----------------------------------------------------------------------------------- the app
@pytest.fixture()
def client():
    return TestClient(create_app(SPEC))


def test_fault_knob_fails_exactly_the_requested_share(client):
    assert client.put("/fault", json={"error_ratio": 0.02}).json() == {"error_ratio": 0.02}
    statuses = [client.get(f"/orders/{i}").status_code for i in range(500)]
    assert statuses.count(503) == 10
    metrics = client.get("/metrics").text
    assert 'orders_requests_total{outcome="error"} 10.0' in metrics
    assert client.put("/fault", json={"error_ratio": 1.5}).status_code == 422


def test_rules_and_detection_endpoints(client):
    assert client.get("/rules").text == render(SPEC)
    assert "ratio_rate5s" in client.get("/rules?scale=60").text
    assert client.get("/rules?scale=7").status_code == 422
    assert client.get("/detection?burn_rate=20").json()["ErrorBudgetFastBurn"]["minutes"] == 46
    assert client.get("/detection?burn_rate=0").status_code == 422
    assert client.get("/healthz").json() == {"status": "ok"}
