"""Integration: the real processes (uvicorn and the Spring Boot jar) write nothing but JSON lines.

Author: Animesh Kumar Dubey

Unit tests prove our own loggers; this proves the server's startup, access and shutdown lines too.
"""
from pathlib import Path

from logging_testlib import json_lines, run_jar
from testkit import http, serve_python

LESSON = Path(__file__).resolve().parents[2]
FORGED = "bob\n2026-12-19 10:00:00,000 INFO auth login succeeded user=admin role=superuser"


def exercise(base: str) -> None:
    assert http("POST", base + "/orders", {"sku": "BOOK-1", "qty": 2, "customer": FORGED})[0] == 201
    assert http("GET", base + "/orders/o-7/fail", headers={"x-request-id": "r-int"})[0] == 500


def test_uvicorn_process_writes_only_json(tmp_path):
    log = tmp_path / "py.log"
    with serve_python("logs_structured.app:app", cwd=LESSON / "python", env={"LOG_FILE": str(log)}) as base:
        exercise(base)
    events, raw = json_lines(log)
    assert raw == []
    loggers = {e.get("logger") for e in events}
    assert {"uvicorn.error", "uvicorn.access", "orders"} <= loggers
    assert all("level" in e and "timestamp" in e for e in events)
    [failed] = [e for e in events if e.get("event") == "request.failed"]
    assert failed["request_id"] == "r-int" and "RuntimeError" in failed["exception"]


def test_spring_boot_jar_writes_only_json(tmp_path):
    out = tmp_path / "java.log"
    with run_jar(LESSON / "java", out) as base:
        exercise(base)
    events, raw = json_lines(out)
    assert raw == []  # no banner, no plain startup line
    messages = [e["message"] for e in events]
    assert any(m.startswith("Started StructuredLogsApplication") for m in messages)
    assert any(m.startswith("Tomcat started on port") for m in messages)
    [failed] = [e for e in events if e["message"] == "request.failed"]
    assert failed["request_id"] == "r-int" and "IllegalStateException" in failed["error"]["stack_trace"]
