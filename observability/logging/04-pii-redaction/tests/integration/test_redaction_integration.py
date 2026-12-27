"""Integration: drive the real uvicorn process and the real Spring Boot jar with fresh secrets, then search
everything each one wrote. Nothing may appear, including in uvicorn's own access log.

Author: Animesh Kumar Dubey
"""
import urllib.parse
from pathlib import Path

from logging_testlib import json_lines, run_jar
from logs_redaction.corpus import leaked, make_corpus
from testkit import http, serve_python

LESSON = Path(__file__).resolve().parents[2]


def drive(base: str, c: dict) -> None:
    body = {"name": "Jane", "email": c["email"], "password": c["password"], "card_number": c["card"]}
    assert http("POST", base + "/signup", body)[0] == 201
    assert http("GET", base + "/profile", headers={"Authorization": f"Bearer {c['jwt']}",
                                                    "Cookie": f"session={c['api_token']}"})[0] == 200
    query = urllib.parse.urlencode({"email": c["email"], "token": c["api_token"]})  # the @ travels as %40
    assert http("GET", f"{base}/search?{query}")[0] == 200
    assert http("POST", base + "/pay", {**body, "card_number": c["card_plain"]})[0] == 402


def test_uvicorn_process_leaks_nothing(tmp_path):
    c = make_corpus()
    log = tmp_path / "py.log"
    with serve_python("logs_redaction.app:app", cwd=LESSON / "python", env={"LOG_FILE": str(log)}) as base:
        drive(base, c)
    text = log.read_text()
    c.pop("db_password")  # not sent over HTTP
    assert leaked(text, c) == {}
    events, raw = json_lines(log)
    access = [e["event"] for e in events if e.get("logger") == "uvicorn.access" and "/search" in e["event"]]
    assert access and "token=[REDACTED]" in access[0] and "j***%40example.com" in access[0]


def test_uvicorn_without_redaction_leaks_everything(tmp_path):
    c = make_corpus()
    log = tmp_path / "py.log"
    with serve_python("logs_redaction.app:app", cwd=LESSON / "python", env={"LOG_FILE": str(log), "REDACT": "0"}) as base:
        drive(base, c)
    c.pop("db_password")
    assert set(leaked(log.read_text(), c)) == set(c)


def test_spring_boot_jar_leaks_nothing(tmp_path):
    c = make_corpus()
    out = tmp_path / "java.log"
    with run_jar(LESSON / "java", out) as base:
        drive(base, c)
    c.pop("db_password")
    assert leaked(out.read_text(), c) == {}
    events, raw = json_lines(out)
    assert raw == [] and any(e["message"] == "payment.failed" for e in events)
