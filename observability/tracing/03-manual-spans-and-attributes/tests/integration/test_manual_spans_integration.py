"""Integration: spans exported without SDK redaction are masked by the Collector's redaction processor.

Author: Animesh Kumar Dubey
"""
import json
import time
from pathlib import Path

import pytest
from testkit import http, serve_python
from tracing_testlib import collector, read_file_exporter

LESSON = Path(__file__).resolve().parents[2]
CARD = "4111111111111111"


@pytest.fixture(scope="module")
def otelcol():
    with collector(LESSON / "collector.yaml", name_prefix="tracing-03") as c:
        yield c


def test_the_collector_masks_what_the_sdk_let_through(otelcol):
    env = {"TRACING_OTLP_ENDPOINT": otelcol["otlp"], "PAYMENTS_REDACT": "0", "PAYMENTS_DEBUG_BODY": "1"}
    with serve_python("tracing_manual.payments:app", cwd=LESSON / "python", env=env) as base:
        code, _ = http("POST", base + "/pay", {"card_number": CARD, "amount_cents": 1200, "email": "ana@shop.example",
                                               "note": "4111 1111 1111 1111, 5555-5555-5555-4444, back to ana%40shop.example"})
        assert code == 201
        spans = []
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and len(spans) < 3:
            time.sleep(0.5)
            spans = read_file_exporter(otelcol["out"] / "traces.jsonl")
    stored = json.dumps([[s["attributes"], s["events"]] for s in spans])
    assert not [s for s in (CARD, "1111 1111", "5555-4444", "ana@shop.example", "ana%40shop") if s in stored]
    auth = next(s for s in spans if s["name"] == "payment.authorize")
    assert "****" in auth["attributes"]["app.request.body"]
    assert auth["attributes"]["redaction.masked.count"] == 1
    event = auth["events"][0]
    assert event["name"] == "fraud.checked" and event["attributes"]["app.customer.email"] == "****"
    assert auth["attributes"]["app.card.last4"] == "1111"  # the safe attributes survive
