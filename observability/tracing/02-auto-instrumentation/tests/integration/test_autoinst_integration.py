"""Integration: the app under ``opentelemetry-instrument`` exports to a real Collector that strips the secrets.

Author: Animesh Kumar Dubey
"""
import time
import urllib.request
from pathlib import Path

import pytest
from tracing_testlib import collector, instrumented_server, read_file_exporter, tree

from tracing_autoinst import agent

LESSON = Path(__file__).resolve().parents[2]
TOKEN = "dev-only-not-a-secret"


@pytest.fixture(scope="module")
def otelcol():
    with collector(LESSON / "collector.yaml", name_prefix="tracing-02") as c:
        yield c


def test_the_collector_removes_what_the_agent_leaked(otelcol):
    env = agent.agent_env(otelcol["otlp"] + "/v1/traces", "orders", tuned=True)
    with instrumented_server("tracing_autoinst.app:app", LESSON / "python", env) as base:
        req = urllib.request.Request(f"{base}/orders/7?token={TOKEN}&page=2", headers={"Authorization": f"Bearer {TOKEN}"})
        assert urllib.request.urlopen(req, timeout=10).status == 200
        spans = []
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and len(spans) < 3:
            time.sleep(0.5)
            spans = read_file_exporter(otelcol["out"] / "traces.jsonl")
    assert tree(spans) == ["GET /orders/{order_id} [SERVER] UNSET", "  GET [CLIENT] UNSET",
                           "    GET /inventory/{sku} [SERVER] UNSET"]
    assert agent.leaks(spans, [TOKEN]) == []
    root = next(s for s in spans if not s["parent_id"])
    assert root["attributes"]["url.query"] == "token=REDACTED&page=2"
    assert "http.request.header.authorization" not in root["attributes"]


def test_the_collector_also_covers_an_agent_nobody_tuned(otelcol):
    """The default attribute names put the query string into http.url and http.target."""
    env = agent.agent_env(otelcol["otlp"] + "/v1/traces", "orders-default", tuned=False)
    with instrumented_server("tracing_autoinst.app:app", LESSON / "python", env) as base:
        req = urllib.request.Request(f"{base}/orders/7?token={TOKEN}&page=2", headers={"Authorization": f"Bearer {TOKEN}"})
        assert urllib.request.urlopen(req, timeout=10).status == 200
        spans = []
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and len(spans) < 7:
            time.sleep(0.5)
            spans = [s for s in read_file_exporter(otelcol["out"] / "traces.jsonl")
                     if s["resource"]["service.name"] == "orders-default"]
    root = next(s for s in spans if not s["parent_id"])
    assert root["attributes"]["http.url"].endswith("/orders/7?token=REDACTED&page=2")
    assert agent.leaks(spans, [TOKEN]) == []
