"""Integration: Prometheus scrapes the running app and its recording rules agree with the Python report.

Author: Animesh Kumar Dubey

The app runs with FAULT_ERROR_EVERY=50 (2% errors). After 1,000 order requests, Prometheus's
``orders:error_budget_remaining:ratio_30d`` and the app's own ``/v1/budget/live`` must give the
same number: 1 - 0.02 / 0.001 = -19 (the budget is spent twenty times over).
"""

import time
from pathlib import Path

import pytest
from slo_promkit import prometheus, scalar, wait_targets_up, wait_value
from testkit import http, serve_python

LESSON = Path(__file__).resolve().parents[2]
QUIET = {"UVICORN_ACCESS_LOG": "false", "UVICORN_LOG_LEVEL": "warning"}


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    with serve_python("slo_budget.app:app", cwd=LESSON / "python", env={"FAULT_ERROR_EVERY": "50", **QUIET}) as app:
        port = app.rsplit(":", 1)[1]
        with prometheus(tmp_path_factory.mktemp("prom"), {"orders": f"127.0.0.1:{port}"},
                        [LESSON / "prometheus/slo-recording-rules.yaml"]) as prom:
            wait_targets_up(prom)
            time.sleep(2)                    # a first sample of every counter at 0
            yield app, prom


def test_prometheus_budget_equals_the_app_report(stack):
    app, prom = stack
    for i in range(1, 1001):
        assert http("GET", f"{app}/orders/{i}")[0] == (500 if i % 50 == 0 else 200)
    wait_value(prom, 'sum(orders_requests_total)', lambda v: v == 1000, timeout=30)
    time.sleep(2.5)                          # one more rule evaluation after the last scrape
    expr = 'orders:error_budget_remaining:ratio_30d{slo="orders-availability"}'
    from_prometheus = wait_value(prom, expr, lambda v: abs(v + 19) < 0.01, timeout=30)
    status, live = http("GET", f"{app}/v1/budget/live")
    assert status == 200 and (live["events"], live["bad"]) == (1000, 20)
    assert live["budget_remaining"] == pytest.approx(-19.0)
    assert from_prometheus == pytest.approx(live["budget_remaining"], abs=0.01)
    assert live["decision"] == "freeze"
    # Every answer was fast, so the latency budget is untouched.
    assert scalar(prom, 'orders:error_budget_remaining:ratio_30d{slo="orders-latency"}') == pytest.approx(1.0)
