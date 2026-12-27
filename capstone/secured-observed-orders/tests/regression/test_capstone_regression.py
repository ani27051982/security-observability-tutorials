"""Regression: what the service answers to every attack, what it records, and what it exports.

Author: Animesh Kumar Dubey

Stable fields only (no ids, times or trace ids). ``redaction_cases.json`` is also read by the
Java tests, so both versions redact the same way.
"""

import json
import logging

from capstone_testkeys import AUDIENCE, ISSUER, Issuer
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from capstone_orders import attack, fault_injector, logs
from capstone_orders.app import create_app
from capstone_orders.auth import JwksCache, TokenValidator
from capstone_orders.redact import redact
from capstone_orders.settings import Settings
from capstone_orders.telemetry import tracer_provider
from testkit import golden

REDACTION_CASES = [
    {"key": "note", "value": "call me on bob@example.com"},
    {"key": "note", "value": "card 4111 1111 1111 1111, exp 12/30"},
    {"key": "note", "value": "order 4111111111111112 is not a card (Luhn)"},
    {"key": "note", "value": "Authorization: Bearer abc.def.ghi"},
    {"key": "note", "value": "token eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl leaked"},
    {"key": "note", "value": "export bob@example.com_2026.csv for a@b.com.x@c.com"},
    {"key": "note", "value": "session_eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl"},
    {"key": "password", "value": "hunter2"},
    {"key": "client_secret", "value": "s3cr3t"},
    {"key": "X-Api-Key", "value": "k-123"},
    {"key": "sku", "value": "WIDGET-1"},
]


class Collect(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []
        self.setFormatter(logs.JsonFormatter("orders-python"))

    def emit(self, record):
        self.lines.append(json.loads(self.format(record)))


def _stack():
    issuer = Issuer()
    exporter = InMemorySpanExporter()
    provider = tracer_provider("orders-python")
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    settings = Settings(issuer=ISSUER, audience=AUDIENCE, faults_enabled=True, abuse_max_failures=10)
    app = create_app(settings, TokenValidator(JwksCache(issuer.jwks), ISSUER, AUDIENCE), provider)
    collect = Collect()
    logging.getLogger().addHandler(collect)
    return issuer, TestClient(app), exporter, collect


def test_attack_report_and_security_events_match_golden():
    issuer, client, _, collect = _stack()
    try:
        alice, bob = issuer.token("alice"), issuer.token("bob")
        results = (attack.token_tampering(client, alice, issuer.public_pem, issuer.kid) + attack.idor(client, alice, bob)
                   + attack.injection(client, alice) + [attack.id_enumeration(client, alice, bob, 12),
                                                        attack.token_guessing(client, 12)])
        report = [{"attack": o.attack, "status": o.status, "blocked": o.blocked, "event": o.expected_event}
                  for o in results]
        golden(__file__, "attack_report.json", report)
        counts = {}
        for line in collect.lines:
            if line.get("security"):
                key = line["event"] + (f" ({line['reason']})" if "reason" in line else "")
                counts[key] = counts.get(key, 0) + 1
        golden(__file__, "security_events.json", counts)
    finally:
        logging.getLogger().removeHandler(collect)


def test_headers_metrics_and_span_tree_match_golden():
    issuer, client, exporter, collect = _stack()
    try:
        chaos = issuer.token("carol", roles=["chaos-engineer"])
        fault_injector.set_faults(client, chaos, error_rate=0.0, latency_ms=5)
        r = client.post("/orders", json={"sku": "WIDGET-1", "quantity": 1}, headers={"Authorization": f"Bearer {issuer.token()}"})
        golden(__file__, "response_headers.json", {k: v for k, v in sorted(r.headers.items())
                                                   if k not in ("content-length", "date")})
        last = exporter.get_finished_spans()[-1].context.trace_id
        spans = [s for s in exporter.get_finished_spans() if s.context.trace_id == last]
        by_id = {s.context.span_id: s.name for s in spans}
        tree = [{"name": s.name, "kind": s.kind.name, "parent": by_id.get(s.parent.span_id) if s.parent else None,
                 "attributes": sorted(s.attributes)} for s in spans]
        golden(__file__, "span_tree.json", sorted(tree, key=lambda d: (d["parent"] or "", d["name"])))
        text = client.get("/metrics").text
        families = set()
        for line in text.splitlines():
            if line.startswith("#") or "{" not in line:
                continue
            name, rest = line.split("{", 1)
            labels = sorted(kv.split("=")[0] for kv in rest.split("}")[0].split(","))
            families.add(f"{name}{{{','.join(labels)}}}")
        families = sorted(f for f in families if "_created{" not in f)  # a switch for the whole process, which other lessons turn off
        golden(__file__, "metric_series.json", families)
    finally:
        logging.getLogger().removeHandler(collect)


def test_redaction_cases_match_golden():
    golden(__file__, "redaction_cases.json",
           [{**c, "redacted": redact({c["key"]: c["value"]})[c["key"]]} for c in REDACTION_CASES])
