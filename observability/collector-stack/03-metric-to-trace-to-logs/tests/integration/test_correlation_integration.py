"""Integration: on the lesson-02 stack, one slow checkout in twenty is found from its metric, then its trace, then its logs.

Author: Animesh Kumar Dubey

``RECORD_FIXTURES=1`` saves the three API responses to tests/fixtures/ for the unit and regression tests.
"""
import json
import os
import time
from pathlib import Path

import httpx
import pytest
from stack_testlib import compose_stack, until
from testkit import http, serve_python

from collector_correlation import app as shop
from collector_correlation.correlate import investigate, logql

LESSON = Path(__file__).resolve().parents[2]
COMPOSE = LESSON.parent / "02-grafana-loki-tempo-prometheus-compose" / "compose.yaml"
FIXTURES = LESSON / "tests" / "fixtures"


@pytest.fixture(scope="module")
def stack():
    with compose_stack(COMPOSE, prefix="collector-stack-03") as urls:
        yield urls


@pytest.fixture(scope="module")
def slow_trace(stack):
    with serve_python("collector_correlation.app:app", cwd=LESSON / "python",
                      env={"OTLP_ENDPOINT": stack["otlp"]}) as base:
        ids = []
        for i in range(20):
            delay = 800 if i == 13 else 15
            ids.append(http("POST", f"{base}/checkout?customer=c-{i}&payments_delay_ms={delay}")[1]["trace_id"])
        time.sleep(5)
    return ids[13]


def test_metric_to_trace_to_logs(stack, slow_trace):
    clients = [httpx.Client(base_url=stack[k], timeout=10) for k in ("prometheus", "tempo", "loki")]

    def run():
        report = investigate(*clients, service=shop.SERVICE)
        return report if report["found"] and report["logs"] else None

    report = until(run, timeout=120, every=3)
    assert report["trace_id"] == slow_trace
    assert report["seconds"] > 0.8 and report["bucket_le"] == "1"
    assert report["slowest_span"] == "payments.charge" and report["slowest_span_ms"] > 790
    [warning] = report["logs"]
    assert warning["severity"] == "WARN" and "double-charge" in warning["body"]
    assert report["all_logs"] == 3   # started, the warning, finished: all in one trace

    if os.environ.get("RECORD_FIXTURES") == "1":
        now = time.time()
        FIXTURES.mkdir(exist_ok=True)
        responses = {
            "exemplars.json": clients[0].get("/api/v1/query_exemplars", params={
                "query": f'checkout_duration_seconds_bucket{{service_name="{shop.SERVICE}"}}',
                "start": now - 900, "end": now + 60}).json(),
            "tempo_trace.json": clients[1].get(f"/api/v2/traces/{slow_trace}").json(),
            "loki_logs.json": clients[2].get("/loki/api/v1/query_range", params={
                "query": logql(shop.SERVICE, slow_trace), "start": int((now - 900) * 1e9)}).json(),
        }
        for name, body in responses.items():
            (FIXTURES / name).write_text(json.dumps(body, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def test_customer_ids_are_not_metric_labels(stack, slow_trace):
    r = httpx.get(f"{stack['prometheus']}/api/v1/series", timeout=10,
                  params={"match[]": f'checkout_duration_seconds_count{{service_name="{shop.SERVICE}"}}'}).json()
    assert len(r["data"]) == 1 and not any("customer" in k for k in r["data"][0])
    assert until(lambda: httpx.get(f"{stack['loki']}/loki/api/v1/query_range", timeout=10, params={
        "query": f'{{service_name="{shop.SERVICE}"}} | app_customer_id="c-13"',
        "start": int((time.time() - 900) * 1e9)}).json()["data"]["result"])
