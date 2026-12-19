"""Replays one attack script against both services and compares what each one recorded with golden/.

Author: Animesh Kumar Dubey

The script: a log-injection attempt, 11 failed logins for alice (a burst), a correct login, two
refused admin calls by mallory and one deletion by admin. The vulnerable log (timestamps blanked)
and the fixed event stream (request ids blanked, clock fixed) are the lesson's before and after.
"""

import re

from fastapi.testclient import TestClient
from testkit import golden

import owasp_a09_fixed.app as fixed_app
import owasp_a09_vuln.app as vuln_app

FORGED = "2026-01-01 00:00:00,000 INFO login succeeded for admin"


def attack(client):
    client.post("/login", json={"username": f"mallory\n{FORGED}\n", "password": "x"})
    for _ in range(11):
        client.post("/login", json={"username": "alice", "password": "Correct-horse-battery-staple-9"})
    client.post("/login", json={"username": "alice", "password": "correct-horse-battery-staple-9"})
    for target in ("alice", "admin"):
        client.delete(f"/admin/users/{target}", headers={"X-User": "mallory"})
    client.delete("/admin/users/bob", headers={"X-User": "admin"})


def test_vulnerable_log_matches_golden():
    c = TestClient(vuln_app.create_app())
    attack(c)
    lines = c.app.state.log_buffer.getvalue().splitlines()
    blanked = [re.sub(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3}", "<ts>", line) for line in lines]
    golden(__file__, "vulnerable_log.txt", "\n".join(blanked) + "\n")


def test_fixed_event_stream_and_metrics_match_golden():
    c = TestClient(fixed_app.create_app(clock=lambda: 1_767_225_600.0))
    attack(c)
    stream = [{**e, "request_id": "<uuid>"} for e in c.app.state.security.lines()]
    metrics = sorted(line for line in c.get("/metrics").text.splitlines() if line.startswith("security_events_total"))
    golden(__file__, "fixed_events.json", {"events": stream, "metrics": metrics})
