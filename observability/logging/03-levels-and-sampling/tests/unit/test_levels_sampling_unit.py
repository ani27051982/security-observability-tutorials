"""Unit tests: runtime levels with expiry and an admin token, rate limiting, per-request sampling.

Author: Animesh Kumar Dubey
"""
import io
import json
import logging

import pytest
import structlog
from fastapi import BackgroundTasks
from fastapi.testclient import TestClient

from logs_sampling.app import RandomLineFilter, configure, create_app, do_work
from logs_sampling.cost import VirtualClock, simulate, trace_ids
from logs_sampling.levels import TemporaryLevels, token_ok
from logs_sampling.sampling import RateLimitFilter, RequestBufferHandler, keep_trace

TOKEN = "test-admin-token"


def events(out: io.StringIO) -> list[dict]:
    return [json.loads(line) for line in out.getvalue().splitlines()]


def test_keep_trace_is_deterministic_and_close_to_the_rate():
    ids = trace_ids(20_000)
    kept = sum(keep_trace(t, 0.1) for t in ids)
    assert 1_850 < kept < 2_150
    assert [keep_trace(t, 0.1) for t in ids[:50]] == [keep_trace(t, 0.1) for t in ids[:50]]
    assert keep_trace(ids[0], 1.0) and not keep_trace(ids[0], 0.0)
    assert keep_trace("0" * 18 + "00000000000001", 0.01)  # tiny random part: kept at any rate > 0
    assert not keep_trace("f" * 32, 0.99)  # largest random part: dropped below rate 1


def record(event: str, level=logging.INFO, name="shop") -> logging.LogRecord:
    return logging.LogRecord(name, level, __file__, 1, {"event": event}, None, None)


def test_rate_limit_allows_a_burst_then_refills_and_reports_suppressed():
    clock = VirtualClock()
    f = RateLimitFilter(per_second=2, burst=2, clock=clock)
    assert [f.filter(record("cache.miss")) for _ in range(5)] == [True, True, False, False, False]
    clock.now = 0.5  # one token back
    r = record("cache.miss")
    assert f.filter(r) and r.msg["suppressed"] == 3
    assert f.filter(record("cache.miss", logging.WARNING))  # warnings are never limited
    assert f.filter(logging.LogRecord("x", logging.INFO, __file__, 1, "plain %s", ("text",), None))


def test_rate_limit_only_touches_the_named_events():
    f = RateLimitFilter(per_second=1, burst=1, clock=VirtualClock(), events={"cache.miss"})
    assert all(f.filter(record("request.received")) for _ in range(10))
    assert [f.filter(record("cache.miss")) for _ in range(3)] == [True, False, False]


def test_request_buffer_writes_whole_requests_or_nothing():
    out = io.StringIO()
    target = logging.StreamHandler(out)
    target.setFormatter(logging.Formatter("%(msg)s"))
    buf = RequestBufferHandler(target, rate=0.0, slow_seconds=1.0, max_records=3)
    logger = logging.getLogger("buffer.test")
    logger.handlers, logger.propagate = [buf], False
    logger.setLevel(logging.INFO)
    fast = iter([0.0, 0.01]).__next__
    with buf.request("a" * 32, clock=fast):
        logger.info("dropped-1")
    with buf.request("b" * 32, clock=iter([0.0, 0.01]).__next__):
        logger.info("kept-because-error")
        logger.error("boom")
    with buf.request("c" * 32, clock=iter([0.0, 2.0]).__next__):
        logger.info("kept-because-slow")
    with buf.request("d" * 32, clock=iter([0.0, 0.01]).__next__):
        for i in range(5):  # past max_records the buffer is written out early, and the rest of the request too
            logger.info(f"long-{i}")
    logger.info("outside-any-request")
    assert out.getvalue().split() == ["kept-because-error", "boom", "kept-because-slow", "long-0", "long-1",
                                      "long-2", "long-3", "long-4", "outside-any-request"]


def test_a_line_written_after_the_request_ended_is_not_lost():
    """A background task still has the request's context when the buffer has already been decided."""
    client, out, _ = app_with("sampled", rate=0.0)

    @client.app.get("/later")
    def later(tasks: BackgroundTasks) -> dict:
        tasks.add_task(structlog.get_logger("shop").error, "receipt.failed")
        return {}

    client.get("/later")
    assert [e["event"] for e in events(out)] == ["receipt.failed"]


def test_temporary_levels_revert_by_themselves():
    clock = VirtualClock()
    levels = TemporaryLevels(clock)
    logging.getLogger("shop.db").setLevel(logging.NOTSET)
    levels.set("shop.db", "debug", 60)
    levels.set("shop.db", "INFO", 60)  # a second change keeps the original level to revert to
    assert levels.effective("shop.db") == "INFO" and levels.active["shop.db"].previous == logging.NOTSET
    clock.now = 59
    assert levels.expire() == []
    clock.now = 60
    assert levels.expire() == ["shop.db"] and logging.getLogger("shop.db").level == logging.NOTSET
    with pytest.raises(ValueError):
        levels.set("shop", "VERBOSE", 60)
    with pytest.raises(ValueError):
        levels.set("shop", "DEBUG", 86_400)


def test_admin_token_comparison():
    assert token_ok(TOKEN, TOKEN)
    assert not token_ok("wrong", TOKEN) and not token_ok(None, TOKEN) and not token_ok(TOKEN, None)


def app_with(policy="everything", rate=0.1):
    out = io.StringIO()
    clock = VirtualClock()
    buffer = configure(out, policy, rate=rate)
    levels = TemporaryLevels(clock)
    return TestClient(create_app(buffer, levels, TOKEN)), out, clock


def test_debug_for_ten_minutes_through_the_admin_api():
    client, out, clock = app_with()
    client.get("/work")
    assert "db.query" not in {e["event"] for e in events(out)}
    assert client.put("/admin/loggers/shop.db", json={"level": "DEBUG"}).status_code == 403
    r = client.put("/admin/loggers/shop.db", json={"level": "DEBUG", "ttl_seconds": 600},
                   headers={"x-admin-token": TOKEN})
    assert r.json() == {"logger": "shop.db", "level": "DEBUG", "reverts_in_seconds": 600}
    client.get("/work")
    assert "db.query" in {e["event"] for e in events(out)}
    assert client.get("/admin/loggers/shop.db", headers={"x-admin-token": TOKEN}).json()["effective_level"] == "DEBUG"
    clock.now = 601
    out.truncate(0), out.seek(0)
    client.get("/work")
    assert "log_level.reverted" in {e["event"] for e in events(out)}
    assert "db.query" not in {e["event"] for e in events(out)}
    assert client.put("/admin/loggers/shop", json={"level": "LOUD"}, headers={"x-admin-token": TOKEN}).status_code == 422
    assert client.get("/admin/loggers/shop").status_code == 403


def test_sampled_app_keeps_failed_requests_whole():
    client, out, _ = app_with("sampled", rate=0.0)
    client.get("/work", params={"order": 1})
    assert out.getvalue() == ""  # sampled out entirely
    client.get("/work", params={"order": 2, "fail": True}, headers={"x-trace-id": "e" * 32})
    lines = events(out)
    assert {e["trace_id"] for e in lines} == {"e" * 32}
    assert [e["event"] for e in lines][0] == "request.received" and "payment.failed" in [e["event"] for e in lines]
    assert client.get("/healthz").json() == {"status": "ok"}


def test_a_request_that_crashes_is_kept_although_nothing_logged_an_error():
    client, out, _ = app_with("sampled", rate=0.0)

    @client.app.get("/crash")
    def crash() -> dict:
        structlog.get_logger("shop").info("cart.loaded")
        raise RuntimeError("the cart has no price")

    with pytest.raises(RuntimeError):
        client.get("/crash")
    assert "cart.loaded" in [e["event"] for e in events(out)]


@pytest.mark.parametrize("sent", ["hello", "4bf92f35", "F" * 32, "0" * 31 + "g", " " + "a" * 31])
def test_a_trace_id_that_is_not_one_is_replaced(sent):
    """The header comes from the caller; keep_trace() must be able to read it, and "whole requests" depends on it."""
    client, out, _ = app_with("sampled", rate=0.1)
    assert client.get("/work", params={"fail": True}, headers={"x-trace-id": sent}).status_code == 200
    (trace_id,) = {e["trace_id"] for e in events(out)}
    assert trace_id != sent and len(trace_id) == 32


def test_random_lines_and_policies():
    f = RandomLineFilter(0.0)
    assert not f.filter(record("x")) and f.filter(record("x", logging.ERROR))
    with pytest.raises(ValueError):
        configure(io.StringIO(), "keep-some")
    out = io.StringIO()
    configure(out, "random-lines", rate=1.0)
    do_work(1, False)
    assert len(events(out)) == 6


def test_cost_simulation_runs_small():
    small = simulate("sampled", requests=1_000)
    assert small["failed_requests_complete"] == "10/10"
    assert simulate("warn-only", requests=200)["requests_complete"] == "0/2"


def test_environment_wiring(monkeypatch, tmp_path):
    import importlib

    import logs_sampling.app as module

    monkeypatch.setenv("LOG_FILE", str(tmp_path / "x.log"))
    monkeypatch.setenv("LOG_POLICY", "sampled")
    module = importlib.reload(module)
    assert TestClient(module.app).get("/healthz").status_code == 200
    structlog.reset_defaults()


def test_rate_limit_on_every_event_deletes_request_context():
    clock = VirtualClock()
    f = RateLimitFilter(per_second=10, clock=clock)  # events=None: every event is limited
    passed = 0
    for i in range(1_000):  # one second at 1,000 requests per second
        clock.now = i / 1_000
        passed += f.filter(record("request.received"))
    assert passed < 25  # 10 burst + 10 refilled: 97.5% of requests lose their first line
