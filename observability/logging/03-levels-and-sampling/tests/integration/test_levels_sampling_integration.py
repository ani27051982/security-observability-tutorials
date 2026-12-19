"""Integration: the real process samples whole requests, keeps every failure, and reverts a temporary level.

Author: Animesh Kumar Dubey
"""
import secrets
import time
from pathlib import Path

from logging_testlib import json_lines
from testkit import http, serve_python

LESSON = Path(__file__).resolve().parents[2]


def test_sampled_process_keeps_failures_whole_and_drops_most_successes(tmp_path):
    log = tmp_path / "app.log"
    token = secrets.token_hex(16)
    env = {"LOG_FILE": str(log), "LOG_POLICY": "sampled", "LOG_SAMPLE_RATE": "0.1", "ADMIN_TOKEN": token}
    sent = {}
    with serve_python("logs_sampling.app:app", cwd=LESSON / "python", env=env) as base:
        for i in range(300):
            trace_id = secrets.token_hex(16)
            fail = i % 30 == 0
            sent[trace_id] = fail
            assert http("GET", f"{base}/work?order={i}&fail={str(fail).lower()}", headers={"x-trace-id": trace_id})[0] == 200
        # a temporary DEBUG for one second on shop.db, then it reverts by itself
        change = {"level": "DEBUG", "ttl_seconds": 1}
        assert http("PUT", base + "/admin/loggers/shop.db", change)[0] == 403
        assert http("PUT", base + "/admin/loggers/shop.db", change, headers={"x-admin-token": token})[0] == 200
        http("GET", base + "/work?fail=true", headers={"x-trace-id": "d" * 32})
        time.sleep(1.2)
        http("GET", base + "/work?fail=true", headers={"x-trace-id": "e" * 32})

    events, raw = json_lines(log)
    assert raw == []
    by_trace = {}
    for e in events:
        by_trace.setdefault(e.get("trace_id"), []).append(e["event"])
    failed = [t for t, fail in sent.items() if fail]
    assert all({"request.received", "payment.failed", "request.completed"} <= set(by_trace[t]) for t in failed)
    kept_ok = [t for t, fail in sent.items() if not fail and t in by_trace]
    assert 5 <= len(kept_ok) <= 60  # about 10% of 290, whole requests only
    assert all("request.completed" in by_trace[t] for t in kept_ok)
    assert "db.query" in by_trace["d" * 32] and "db.query" not in by_trace["e" * 32]
    assert any(e["event"] == "log_level.reverted" and e["target_logger"] == "shop.db" for e in events)
