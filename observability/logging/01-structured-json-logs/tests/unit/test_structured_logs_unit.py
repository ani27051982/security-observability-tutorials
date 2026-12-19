"""Unit tests: every line is one JSON event, tracebacks stay in one line, forged lines do not survive.

Author: Animesh Kumar Dubey
"""
import io
import json
import logging
from datetime import datetime, timezone

import pytest
import structlog
from fastapi.testclient import TestClient

from logs_structured.analysis import FORGED, forged_lines, ship
from logs_structured.app import create_app
from logs_structured.logconfig import configure, utc_now

FIXED = datetime(2026, 12, 19, 10, 0, 0, 123000, tzinfo=timezone.utc)


def run_requests(fmt: str) -> str:
    out = io.StringIO()
    configure(out, fmt=fmt, clock=lambda: FIXED)
    client = TestClient(create_app(), raise_server_exceptions=False)
    client.post("/orders", json={"sku": "BOOK-1", "qty": 2, "customer": FORGED}, headers={"x-request-id": "r1"})
    client.get("/orders/o-7/fail", headers={"x-request-id": "r2"})
    logging.getLogger("thirdparty.sdk").warning("retrying %s", "payments")
    return out.getvalue()


def test_every_json_line_parses_and_has_level_and_timestamp():
    shipped = ship(run_requests("json"))
    assert shipped.raw == []
    assert shipped.total == shipped.with_level() >= 5  # ours plus httpx and uvicorn-style lines
    assert all(e["timestamp"] == "2026-12-19T10:00:00.123Z" and e["service"] == "orders" for e in shipped.events)


def test_fields_are_queryable_without_regex():
    shipped = ship(run_requests("json"))
    [created] = shipped.find(event="order.created")
    assert created["sku"] == "BOOK-1" and created["qty"] == 2 and created["request_id"] == "r1"
    assert [e["status"] for e in shipped.find(event="request.completed")] == [201, 500]


def test_traceback_is_one_event_in_json_and_many_lines_in_text():
    json_failed = ship(run_requests("json")).find(event="request.failed")
    assert len(json_failed) == 1 and "RuntimeError: payment provider timed out for o-7" in json_failed[0]["exception"]
    assert json_failed[0]["request_id"] == "r2" and json_failed[0]["level"] == "error"
    text = ship(run_requests("text"))
    # the shipper sees the traceback as separate events, none of them JSON and most without a level
    assert text.events == [] and text.total >= 10
    assert sum(1 for line in text.raw if " ERROR " in line) == 1


def test_log_forging_works_on_text_and_fails_on_json():
    assert len(forged_lines(run_requests("text"))) == 1
    json_out = run_requests("json")
    assert forged_lines(json_out) == []
    [created] = ship(json_out).find(event="order.created")
    assert created["customer"] == FORGED  # kept intact, newline escaped inside the string


def test_third_party_stdlib_loggers_are_json_too():
    [line] = ship(run_requests("json")).find(logger="thirdparty.sdk")
    assert line["event"] == "retrying payments" and line["level"] == "warning"


def test_health_and_uvicorn_handlers_are_replaced():
    logging.getLogger("uvicorn.access").addHandler(logging.StreamHandler())
    out = io.StringIO()
    configure(out)
    assert logging.getLogger("uvicorn.access").handlers == []
    assert TestClient(create_app()).get("/healthz").json() == {"status": "ok"}
    logging.getLogger("uvicorn.access").info("GET /healthz 200")
    assert ship(out.getvalue()).find(logger="uvicorn.access")


def test_unknown_format_is_rejected_and_clock_is_utc():
    with pytest.raises(ValueError):
        configure(io.StringIO(), fmt="xml")
    assert utc_now().tzinfo is timezone.utc


def test_module_app_is_configured_from_environment(monkeypatch, tmp_path):
    import importlib

    import logs_structured.app as module

    monkeypatch.setenv("LOG_FORMAT", "json")
    monkeypatch.setenv("LOG_FILE", str(tmp_path / "app.log"))
    importlib.reload(module)
    assert ship((tmp_path / "app.log").read_text()).find(event="orders app configured")
    assert TestClient(module.app).post("/orders", json={"sku": "A", "qty": 1, "customer": "c"}).status_code == 201
    structlog.reset_defaults()


def test_non_object_json_is_counted_as_raw():
    shipped = ship('[1, 2]\n\n{"level": "info"}\nplain')
    assert shipped.total == 3 and shipped.with_level() == 1 and len(shipped.raw) == 2
    assert json.loads('{"a": 1}') == {"a": 1}
