"""Integration: a real Prometheus loads the generated rules (windows divided by 60) and pages.

Author: Animesh Kumar Dubey

With scale 60 the fast-burn alert reads 1m and 5s windows and waits ``for: 2s``. A background
client sends about 100 requests a second to the app. The test then:

1. keeps errors at 0% and checks nothing fires;
2. sets 5% errors (burn 50) and waits for ErrorBudgetFastBurn to fire;
3. sets 0% again and checks the alert stops firing within seconds, while the 1m (long) window
   is still far over the threshold: the short window is what resets the page.
"""

import threading
import time
from pathlib import Path

import pytest
import requests
from slo_burnrate.rules import render
from slo_burnrate.spec import load
from slo_promkit import alerts, prometheus, scalar, wait_alert, wait_targets_up
from testkit import http, serve_python

LESSON = Path(__file__).resolve().parents[2]
QUIET = {"UVICORN_ACCESS_LOG": "false", "UVICORN_LOG_LEVEL": "warning"}


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    rules = tmp_path_factory.mktemp("rules") / "scaled.yaml"
    rules.write_text(render(load(LESSON / "slo-spec.yaml"), scale=60))
    # serve_python never reads the app's stdout, so a chatty access log would fill the pipe and block the app.
    with serve_python("slo_burnrate.app:app", cwd=LESSON / "python", env=QUIET) as app:
        stop = threading.Event()

        def traffic():
            with requests.Session() as s:
                i = 0
                while not stop.is_set():
                    i += 1
                    s.get(f"{app}/orders/{i}", timeout=5)
                    time.sleep(0.01)

        worker = threading.Thread(target=traffic, daemon=True)
        worker.start()
        port = app.rsplit(":", 1)[1]
        try:
            with prometheus(tmp_path_factory.mktemp("prom"), {"orders": f"127.0.0.1:{port}"}, [rules]) as prom:
                wait_targets_up(prom)
                yield app, prom
        finally:
            stop.set()
            worker.join(10)


def _firing(prom, name):
    return [a for a in alerts(prom) if a["labels"]["alertname"] == name and a["state"] == "firing"]


def test_fast_burn_fires_and_the_short_window_resets_it(stack):
    app, prom = stack
    time.sleep(8)
    assert not _firing(prom, "ErrorBudgetFastBurn"), "no page at 0% errors"

    assert http("PUT", f"{app}/fault", {"error_ratio": 0.05})[0] == 200
    started = time.monotonic()
    alert = wait_alert(prom, "ErrorBudgetFastBurn", timeout=90)
    fired_after = time.monotonic() - started
    assert alert["labels"]["severity"] == "page" and alert["labels"]["long_window"] == "1m"
    assert fired_after < 60

    assert http("PUT", f"{app}/fault", {"error_ratio": 0.0})[0] == 200
    deadline = time.monotonic() + 30
    while _firing(prom, "ErrorBudgetFastBurn") and time.monotonic() < deadline:
        time.sleep(0.5)
    assert not _firing(prom, "ErrorBudgetFastBurn"), "the page did not reset when errors stopped"
    long_ratio = scalar(prom, 'slo:sli_error:ratio_rate1m{slo="orders-availability"}')
    assert long_ratio is not None and long_ratio > 14.4 * 0.001, "the long window alone would still page"
