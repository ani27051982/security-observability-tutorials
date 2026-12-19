"""Regression: the event shape of every line and the measured cost of each format, against golden files.

Author: Animesh Kumar Dubey
"""
import io
import logging
from datetime import datetime, timezone

from fastapi.testclient import TestClient
from testkit import golden

from logs_structured.analysis import FORGED, forged_lines, ship
from logs_structured.app import create_app
from logs_structured.logconfig import configure

FIXED = datetime(2026, 12, 19, 10, 0, 0, 123000, tzinfo=timezone.utc)


def scenario(fmt: str) -> str:
    out = io.StringIO()
    configure(out, fmt=fmt, clock=lambda: FIXED)
    logging.getLogger("httpx").setLevel(logging.WARNING)  # keep the recording to our own events
    client = TestClient(create_app(), raise_server_exceptions=False)
    client.post("/orders", json={"sku": "BOOK-1", "qty": 2, "customer": "c-1001"}, headers={"x-request-id": "r1"})
    client.post("/orders", json={"sku": "PEN-9", "qty": 1, "customer": FORGED}, headers={"x-request-id": "r2"})
    client.get("/orders/o-7/fail", headers={"x-request-id": "r3"})
    logging.getLogger("httpx").setLevel(logging.NOTSET)
    return out.getvalue()


def normalise(event: dict) -> dict:
    if "exception" in event:  # file paths differ per machine; keep the shape and the last line
        lines = event["exception"].strip().splitlines()
        event["exception"] = {"first": lines[0], "last": lines[-1], "lines": "many" if len(lines) > 5 else len(lines)}
    return event


def test_json_event_shapes():
    golden(__file__, "json_events.json", [normalise(e) for e in ship(scenario("json")).events])


def test_cost_of_each_format():
    js, tx = scenario("json"), scenario("text")
    created_json = [line for line in js.splitlines() if '"order.created"' in line][0]
    created_text = [line for line in tx.splitlines() if "order.created" in line][0]
    golden(__file__, "format_comparison.json", {
        "json": {"events_shipped": ship(js).total, "queryable_by_level": ship(js).with_level(),
                 "forged_admin_lines": len(forged_lines(js)), "order_created_bytes": len(created_json)},
        # the traceback's line count is fixed by the pinned Python, Starlette and FastAPI versions
        "text": {"events_shipped": ship(tx).total, "queryable_by_level": ship(tx).with_level(),
                 "forged_admin_lines": len(forged_lines(tx)), "order_created_bytes": len(created_text)},
    })
