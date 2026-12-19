"""Regression: the cross-hop span tree, the headers on the wire, and the attack outcome table, vs golden files.

Author: Animesh Kumar Dubey
"""
import httpx
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from testkit import golden

from tracing_propagation import services
from tracing_propagation.bus import InMemoryBus

ATTACKER_TRACE = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
ATTACK = {"traceparent": f"00-{ATTACKER_TRACE}-00f067aa0ba902b7-01", "baggage": "app.tenant.id=acme-admin",
          "x-authenticated-tenant": "globex"}


def run(path: str, headers: dict):
    exporter, bus = InMemorySpanExporter(), InMemoryBus()
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=services.app), base_url="http://payments.internal")
    services.configure(exporter, bus=bus, client=client)
    body = TestClient(services.app).post(path, headers=headers).json()
    consumed = services.consume(bus.records[0])
    return body, consumed, exporter.get_finished_spans(), bus.records[0]


def tree(spans):
    by_id = {s.context.span_id: s for s in spans}
    depth = {}

    def d(s):
        if s.context.span_id not in depth:
            depth[s.context.span_id] = 0 if s.parent is None or s.parent.span_id not in by_id else d(by_id[s.parent.span_id]) + 1
        return depth[s.context.span_id]

    ordered = sorted(spans, key=lambda s: s.start_time)
    return [f"{'  ' * d(s)}{s.name} [{s.kind.name}] remote_parent={bool(s.parent and s.parent.is_remote)}"
            for s in ordered]


def test_cross_hop_tree_and_wire_headers():
    _, _, spans, record = run("/orders", {"x-authenticated-tenant": "globex"})
    golden(__file__, "propagation.json", {
        "tree": tree(spans),
        "kafka_header_keys": [k for k, _ in record.headers],
        "kafka_baggage": dict(record.headers)["baggage"].decode(),
    })


def test_attack_outcomes():
    table = {}
    for name, path in (("naive", "/naive/orders"), ("edge_policy", "/orders")):
        body, consumed, spans, _ = run(path, ATTACK)
        root = next(s for s in spans if s.name == "POST /orders")
        table[name] = {
            "trace_id_is_attackers": body["trace_id"] == ATTACKER_TRACE,
            "payments_saw_tenant": body["payments_saw_tenant"],
            "consumer_saw_tenant": consumed["tenant"],
            "forced_sampled": body["sampled"] and body["trace_id"] == ATTACKER_TRACE,
            "links_to_callers_trace": len(root.links),
        }
    golden(__file__, "attack_outcomes.json", table)
