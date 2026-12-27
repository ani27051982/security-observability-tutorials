"""Exploit tests for A09: attacks invisible or forgeable in vulnerable/ logs, detected and alerted in fixed/.

Author: Animesh Kumar Dubey
"""

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from testkit import need, sh

import owasp_a09_fixed.app as fixed_app
import owasp_a09_vuln.app as vuln_app

LESSON = Path(__file__).resolve().parents[2]
FORGED = "2026-01-01 00:00:00,000 INFO login succeeded for admin"
INJECTION = f"mallory\n{FORGED}\n"


class Clock:
    def __init__(self):
        self.now = 1_767_225_600.0

    def __call__(self):
        return self.now


@pytest.fixture
def vuln():
    return TestClient(vuln_app.create_app())


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def fixed(clock):
    return TestClient(fixed_app.create_app(clock=clock))


def vuln_lines(client):
    return client.app.state.log_buffer.getvalue().splitlines()


def events(client, name=None):
    return [e for e in client.app.state.security.lines() if name is None or e["event"] == name]


def login(c, user, pw="wrong", **headers):
    return c.post("/login", json={"username": user, "password": pw}, headers=headers)


# --- 1. log injection ------------------------------------------------------------------------
def test_crlf_in_a_username_forges_a_log_line_on_vulnerable(vuln):
    assert login(vuln, INJECTION).status_code == 401
    lines = vuln_lines(vuln)
    assert FORGED in lines  # a whole line the attacker wrote, indistinguishable from a real one
    assert not any("login succeeded for admin" in line and line != FORGED for line in lines)


def test_crlf_stays_inside_one_json_field_on_fixed(fixed):
    login(fixed, INJECTION)
    raw = fixed.app.state.security.buffer.getvalue().splitlines()
    assert len(raw) == 1 and raw[0].count("\n") == 0  # one event, one line
    assert "\\n" in raw[0]  # the newline is escaped text now
    assert events(fixed)[0]["user"] == INJECTION
    assert events(fixed, "authn_login_success") == []


def test_long_attacker_input_is_truncated_on_fixed(fixed):
    login(fixed, "x" * 10_000)
    assert events(fixed)[0]["user"] == "x" * 128 + "...(truncated)"


# --- 2. secrets in logs ------------------------------------------------------------------------
def test_failed_login_logs_the_password_on_vulnerable(vuln):
    login(vuln, "alice", "correct-horse-battery-staple-8")  # one character off the real one
    assert any("correct-horse-battery-staple-8" in line for line in vuln_lines(vuln))


def test_no_password_reaches_the_log_on_fixed(fixed):
    login(fixed, "alice", "correct-horse-battery-staple-8")
    login(fixed, "alice", "correct-horse-battery-staple-9")
    text = fixed.app.state.security.buffer.getvalue()
    assert "correct-horse" not in text and "password" not in text


# --- 3. no trace vs an audit trail ------------------------------------------------------------
def test_probing_and_admin_actions_leave_no_trace_on_vulnerable(vuln):
    for name in ("alice", "bob", "admin"):
        assert vuln.delete(f"/admin/users/{name}", headers={"X-User": "mallory"}).status_code == 403
    assert vuln.delete("/admin/users/bob", headers={"X-User": "admin"}).status_code == 200
    assert vuln.delete("/admin/users/bob", headers={"X-User": "admin"}).status_code == 404
    assert vuln_lines(vuln) == []  # three refused calls and a deletion: zero lines
    assert vuln.get("/healthz").json() == {"status": "ok"}


def test_probing_and_admin_actions_are_events_on_fixed(fixed):
    for name in ("alice", "bob", "admin"):
        fixed.delete(f"/admin/users/{name}", headers={"X-User": "mallory"})
    fixed.delete("/admin/users/bob", headers={"X-User": "admin"})
    assert fixed.delete("/admin/users/bob", headers={"X-User": "admin"}).status_code == 404
    denied = events(fixed, "authz_fail")
    assert [(e["user"], e["resource"], e["level"]) for e in denied] == [
        ("mallory", "/admin/users/alice", "WARN"), ("mallory", "/admin/users/bob", "WARN"),
        ("mallory", "/admin/users/admin", "WARN")]
    (deleted,) = events(fixed, "user_deleted")
    assert (deleted["user"], deleted["target"], deleted["source_ip"]) == ("admin", "bob", "testclient")


def test_request_id_is_echoed_only_when_it_is_a_uuid_on_fixed(fixed):
    rid = "6f1c2b9e-1d3a-4c5e-9f00-0123456789ab"
    r = login(fixed, "alice", **{"X-Request-ID": rid})
    assert r.headers["X-Request-ID"] == rid and events(fixed)[0]["request_id"] == rid
    r = login(fixed, "alice", **{"X-Request-ID": "x\nforged"})
    assert r.headers["X-Request-ID"] != "x\nforged" and len(events(fixed)[1]["request_id"]) == 36
    assert fixed.get("/healthz").status_code == 200


def test_a_crash_has_a_request_id_and_an_event_on_fixed(clock):
    app = fixed_app.create_app(clock=clock)
    c = TestClient(app, raise_server_exceptions=False)  # as over the network: the exception stays in the server
    app.state.users["alice"] = "not bytes"  # a broken record: comparing the hash raises TypeError
    rid = "6f1c2b9e-1d3a-4c5e-9f00-0123456789ab"
    r = login(c, "alice", "secret-in-a-crash", **{"X-Request-ID": rid})
    assert r.status_code == 500 and r.headers["X-Request-ID"] == rid
    (crash,) = events(c)  # the login decided nothing, so this is the only trace of the attempt
    assert (crash["event"], crash["level"], crash["request_id"]) == ("sys_crash", "ERROR", rid)
    assert (crash["resource"], crash["action"], crash["error"]) == ("/login", "POST", "TypeError")
    assert "secret-in-a-crash" not in app.state.security.buffer.getvalue()
    assert 'security_events_total{event="sys_crash"} 1.0' in c.get("/metrics").text
    with pytest.raises(TypeError):  # still raised: the server logs the traceback
        login(TestClient(app), "alice")


def test_a_password_that_is_not_valid_unicode_is_a_failed_login_on_fixed(clock):
    """JSON can carry half a surrogate pair; hashing it crashed, so such guesses left no event and named real users."""
    c = TestClient(fixed_app.create_app(clock=clock), raise_server_exceptions=False)
    for user in ("alice", "nobody"):
        body = '{"username": "%s", "password": "\\ud800"}' % user
        assert c.post("/login", content=body, headers={"content-type": "application/json"}).status_code == 401
    assert [(e["event"], e["user"]) for e in events(c)] == [("authn_login_fail", "alice"), ("authn_login_fail", "nobody")]


# --- 4. detection and metrics ---------------------------------------------------------------
def test_brute_force_raises_one_critical_event_on_fixed(fixed, clock):
    for _ in range(12):
        login(fixed, "alice")
        clock.now += 1
    (alert,) = events(fixed, "authn_brute_force_suspected")
    assert alert["level"] == "CRITICAL" and alert["failures"] == 10 and alert["user"] == "alice"
    assert login(fixed, "alice", "correct-horse-battery-staple-9").status_code == 200
    (after,) = events(fixed, "authn_login_successafterfail")
    assert after["previous_failures"] == 12  # the success after a burst is itself a signal


def test_slow_guessing_stays_below_the_detector_on_fixed(fixed, clock):
    for _ in range(15):
        login(fixed, "alice")
        clock.now += 10  # 6 per minute: under 10 per 60 s
    assert events(fixed, "authn_brute_force_suspected") == []
    assert login(fixed, "bob", "plum-tractor-anvil-77").status_code == 200
    assert events(fixed, "authn_login_success")[0]["user"] == "bob"


def test_parallel_guesses_cannot_step_over_the_threshold_on_fixed(clock):
    """Failures 10 and 11 arrive together: each must see its own count, or both see 11 and nobody raises the event."""
    def slow_clock():
        time.sleep(0.02)  # every look at the clock lets the other thread run
        return clock.now

    app = fixed_app.create_app(clock=slow_clock)
    sec, together = app.state.security, threading.Barrier(2)
    for _ in range(9):
        login(TestClient(app), "alice")

    def fail(_):
        together.wait()
        sec.login_failed("rid", "alice", "192.0.2.1", known=True)

    with ThreadPoolExecutor(2) as pool:
        list(pool.map(fail, range(2)))
    assert len(events(TestClient(app), "authn_brute_force_suspected")) == 1


def test_made_up_names_and_old_events_do_not_fill_the_memory_on_fixed(clock, monkeypatch):
    monkeypatch.setattr(fixed_app, "_hash", lambda password: password.encode())
    c = TestClient(fixed_app.create_app(clock=clock))
    sec = c.app.state.security
    for i in range(1_200):
        assert login(c, f"no-such-user-{i}").status_code == 401
    assert 'authn_login_fail"} 1200.0' in c.get("/metrics").text  # every one of them is an event and is counted
    assert len(sec.failures) == 0  # but only accounts that exist can be broken into, so only they have a counter
    assert len(sec.lines()) == 1_000  # the events themselves went to the log; memory keeps the latest
    login(c, "bob")
    assert list(sec.failures) == ["bob"]
    c.delete("/admin/users/bob", headers={"X-User": "admin"})
    assert len(sec.failures) == 0


def test_without_a_log_file_the_events_go_to_the_console_on_fixed(capfd):
    login(TestClient(fixed_app.create_app()), "alice")
    assert '"event": "authn_login_fail"' in capfd.readouterr().err


def test_metrics_count_every_event_and_start_at_zero_on_fixed(fixed):
    before = fixed.get("/metrics").text
    assert 'security_events_total{event="authn_brute_force_suspected"} 0.0' in before
    for _ in range(3):
        login(fixed, "alice")
    fixed.delete("/admin/users/bob", headers={"X-User": "mallory"})
    after = fixed.get("/metrics").text
    assert 'security_events_total{event="authn_login_fail"} 3.0' in after
    assert 'security_events_total{event="authz_fail"} 1.0' in after


def test_vulnerable_success_is_logged_but_says_nothing_useful(vuln):
    assert login(vuln, "alice", "correct-horse-battery-staple-9").json() == {"user": "alice"}
    (line,) = vuln_lines(vuln)
    assert line.endswith("INFO login succeeded for alice")  # no source, no request id, not parseable


def test_log_file_receives_the_same_events(tmp_path):
    v, f = tmp_path / "v.log", tmp_path / "f.log"
    login(TestClient(vuln_app.create_app(log_file=str(v))), "alice")
    login(TestClient(fixed_app.create_app(log_file=str(f))), "alice")
    assert "login failed for alice" in v.read_text()
    assert json.loads(f.read_text())["event"] == "authn_login_fail"


# --- 5. alert rules ---------------------------------------------------------------------------
def test_alert_rules_are_valid_and_their_unit_tests_pass():
    promtool = need("promtool")
    sh([promtool, "check", "rules", "security-alerts.yml"], cwd=LESSON / "alerts")
    out = sh([promtool, "test", "rules", "security-alerts.test.yml"], cwd=LESSON / "alerts")
    assert "SUCCESS" in out.stdout + out.stderr
