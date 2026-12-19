"""Regression: which span every line of one checkout belongs to, and the correlation rate per pool mode.

Author: Animesh Kumar Dubey

Ids are random, so they are replaced by stable references (T1, S1, ...) in order of first appearance.
"""
import json

import httpx
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from testkit import golden

from logs_trace_ids.app import create_app
from logs_trace_ids.telemetry import capture, configure_logging, make_tracer_provider

TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"


def run(pool: str, checkouts: int = 20):
    out = capture()
    configure_logging("checkout", out)
    exporter = InMemorySpanExporter()
    app = create_app("checkout", make_tracer_provider("checkout", exporter))
    app.state.payments = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://payments")
    client = TestClient(app)
    for i in range(checkouts):
        client.post("/checkout", params={"order_id": f"o-{i}", "pool": pool},
                    headers={"traceparent": f"00-{TRACE[:-4]}{i:04d}-00f067aa0ba902b7-01"})
    return [json.loads(line) for line in out.getvalue().splitlines() if line.strip()], exporter.get_finished_spans()


def references(events, spans):
    names, refs = {}, []
    span_names = {format(s.context.span_id, "016x"): s.name for s in spans}

    def ref(prefix, value):
        return names.setdefault(value, f"{prefix}{sum(1 for v in names.values() if v.startswith(prefix)) + 1}")

    for e in events:
        refs.append({"event": e["event"], "trace": ref("T", e.get("trace_id", "none")),
                     "span": span_names.get(e.get("span_id"), "none"), "request_id": "set" if "request_id" in e else "missing"})
    return refs


def test_one_checkout_line_by_line():
    events, spans = run("copy", checkouts=1)
    golden(__file__, "one_checkout_copy.json", references(events, spans))
    events, spans = run("naive", checkouts=1)
    golden(__file__, "one_checkout_naive.json", references(events, spans))


def test_correlation_rate_per_pool_mode():
    report = {}
    for pool in ("copy", "naive"):
        events, spans = run(pool)
        sent = {f"{TRACE[:-4]}{i:04d}" for i in range(20)}
        correlated = sum(1 for e in events if e.get("trace_id") in sent)
        report[pool] = {"lines": len(events), "lines_with_request_trace_id": correlated,
                        "traces_exported": len({s.context.trace_id for s in spans})}
    golden(__file__, "correlation_rate.json", report)
