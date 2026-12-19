"""Integration: the shop exports over OTLP/HTTP to a real Collector, which writes the spans to a file.

Author: Animesh Kumar Dubey
"""
from pathlib import Path

import pytest
from testkit import http, serve_python
from tracing_testlib import collector, read_file_exporter, tree

LESSON = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def otelcol():
    with collector(LESSON / "collector.yaml", name_prefix="tracing-01") as c:
        yield c


def test_spans_reach_the_collector_with_their_resource(otelcol):
    env = {"TRACING_OTLP_ENDPOINT": otelcol["otlp"], "DEPLOY_ENV": "integration"}
    with serve_python("tracing_concepts.shop:app", cwd=LESSON / "python", env=env) as base:
        code, _ = http("POST", base + "/checkout", {"items": [{"sku": "A1", "cents": 500}], "card": "4242"})
        assert code == 201
        code, _ = http("POST", base + "/checkout", {"items": [{"sku": "A1", "cents": 500}], "card": "0002"})
        assert code == 402
    import time
    deadline = time.monotonic() + 30
    spans = []
    while time.monotonic() < deadline and len(spans) < 8:
        spans = read_file_exporter(otelcol["out"] / "traces.jsonl")
        time.sleep(0.5)
    assert len(spans) == 8
    traces = {}
    for s in spans:
        traces.setdefault(s["trace_id"], []).append(s)
    assert len(traces) == 2
    for t in traces.values():
        assert tree(t)[0].startswith("POST /checkout [SERVER]")
        assert len(tree(t)) == 4
    resource = spans[0]["resource"]
    assert resource["service.name"] == "shop" and resource["deployment.environment.name"] == "integration"
    declined = [s for s in spans if s["name"] == "POST" and s["attributes"]["http.response.status_code"] == 402]
    assert declined and declined[0]["status"] == "ERROR"
