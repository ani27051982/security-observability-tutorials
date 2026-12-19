"""Regression: the app under the real ``opentelemetry-instrument`` agent, default vs tuned, recorded to golden files.

Author: Animesh Kumar Dubey
"""
import urllib.request
from pathlib import Path

import pytest
from testkit import golden
from tracing_testlib import OtlpSink, instrumented_server, tree

from tracing_autoinst import agent

LESSON = Path(__file__).resolve().parents[2]
TOKEN = "dev-only-not-a-secret"
SHOW = ["http.route", "http.status_code", "http.response.status_code", "url.query",
        "http.request.header.authorization"]


def run(tuned: bool) -> list[dict]:
    with OtlpSink() as sink:
        env = agent.agent_env(sink.endpoint + "/v1/traces", "orders", tuned=tuned)
        with instrumented_server("tracing_autoinst.app:app", LESSON / "python", env) as base:
            req = urllib.request.Request(f"{base}/orders/7?token={TOKEN}",
                                         headers={"Authorization": f"Bearer {TOKEN}"})
            urllib.request.urlopen(req, timeout=10).read()
            want = 3 if tuned else 7
            return sink.wait_for(lambda s: len(s) >= want)


@pytest.fixture(scope="module")
def runs():
    return {"default": run(tuned=False), "tuned": run(tuned=True)}


def test_span_trees_default_vs_tuned(runs):
    recorded = {}
    for mode, spans in runs.items():
        resource = spans[0]["resource"]
        recorded[mode] = {
            "tree": tree(spans, SHOW),
            "spans": len(spans),
            "noise_spans": agent.noise(s["name"] for s in spans)[0],
            "root_attribute_keys": sorted(next(s for s in spans if not s["parent_id"])["attributes"]),
            "resource_keys": sorted(k for k in resource if k != "service.instance.id"),
        }
    golden(__file__, "agent_span_trees.json", recorded)


def test_header_capture_leaks_the_bearer_token_unless_sanitized(runs):
    assert "GET /orders/{order_id}: http.request.header.authorization" in agent.leaks(runs["default"], [TOKEN])
    root = next(s for s in runs["tuned"] if not s["parent_id"])
    assert root["attributes"]["http.request.header.authorization"] == ["[REDACTED]"]


def test_a_token_in_the_query_string_leaks_even_when_tuned(runs):
    # The instrumentation redacts known signature parameters (sig, X-Amz-Signature), not "token".
    assert agent.leaks(runs["tuned"], [TOKEN]) == ["GET /orders/{order_id}: url.query"]
