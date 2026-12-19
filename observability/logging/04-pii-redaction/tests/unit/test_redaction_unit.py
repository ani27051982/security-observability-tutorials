"""Unit tests: every leak path is closed, the useful parts survive, and look-alikes are not masked.

Author: Animesh Kumar Dubey
"""
import io
import json
import logging
import time

import structlog
from fastapi.testclient import TestClient

from logs_redaction.app import configure, create_app
from logs_redaction.corpus import leaked, make_corpus
from logs_redaction.redact import MASK, luhn_ok, redact_event, redact_text, redact_value


def drive(client: TestClient, c: dict) -> None:
    body = {"name": "Jane", "email": c["email"], "password": c["password"], "card_number": c["card"]}
    assert client.post("/signup", json=body).status_code == 201
    assert client.get("/profile", headers={"Authorization": f"Bearer {c['jwt']}", "Cookie": f"session={c['api_token']}"}).status_code == 200
    assert client.post("/pay", json={**body, "card_number": c["card_plain"]}).status_code == 402
    logging.getLogger("uvicorn.access").info('%s - "%s %s HTTP/%s" %d', "127.0.0.1:5000", "GET",
                                             f"/search?email={c['email']}&token={c['api_token']}", "1.1", 200)
    logging.getLogger("db").warning("connecting to postgresql://orders:%s@db:5432/orders", c["db_password"])
    structlog.get_logger("auth").info("token.issued", detail=f"issued {c['jwt']} to {c['email']}")


def run(redact: bool):
    out, c = io.StringIO(), make_corpus()
    configure(out, redact=redact)
    drive(TestClient(create_app()), c)
    return out.getvalue(), c


def test_without_redaction_every_secret_leaks():
    output, c = run(redact=False)
    assert set(leaked(output, c)) == set(c)  # all seven values, through six different paths


def test_with_redaction_nothing_leaks_and_lines_stay_useful():
    output, c = run(redact=True)
    assert leaked(output, c) == {}
    lines = [json.loads(line) for line in output.splitlines()]
    signup = next(e for e in lines if e["event"] == "signup.received")
    assert signup["body"]["password"] == MASK and signup["body"]["card_number"] == MASK
    assert signup["body"]["email"] == "j***@example.com" and signup["body"]["name"] == "Jane"
    failed = next(e for e in lines if e["event"] == "payment.failed")
    assert "[CARD ****4444]" in failed["exception"] and "ValueError" in failed["exception"]
    sdk_line = next(e for e in lines if e["logger"] == "payments.sdk")
    assert sdk_line["event"].startswith("charging card [CARD ****1111] for j***@example.com")
    auth = next(e for e in lines if e["event"] == "auth.checked")
    assert auth["headers"]["authorization"] == MASK and auth["headers"]["cookie"] == MASK
    assert auth["headers"]["host"] == "testserver"


def test_patterns_and_look_alikes():
    assert redact_text("order 1234567890123456 shipped") == "order 1234567890123456 shipped"  # fails Luhn
    assert redact_text("card 4111-1111-1111-1111") == "card [CARD ****1111]"
    assert redact_text("Bearer abcdefgh12345678") == f"Bearer {MASK}"
    assert redact_text("https://bob:hunter2@example.com/x") == f"https://{MASK}@example.com/x"
    assert redact_text("/cb?code=abc123&state=xyz") == f"/cb?code={MASK}&state=xyz"
    assert redact_text("2026-12-19T10:00:00.123Z") == "2026-12-19T10:00:00.123Z"
    trace = "4bf92f3577b34da6a3ce929d0e0e4736"
    assert redact_event(None, None, {"trace_id": "4111111111111111", "x": trace}) == {"trace_id": "4111111111111111", "x": trace}
    assert redact_value(4111111111111111) == "[CARD ****1111]" and redact_value(1234567890123) == 1234567890123
    assert redact_value(("a@b.example.com", None, True, 1.5)) == ["a***@b.example.com", None, True, 1.5]
    assert redact_value({"API-Key": "k", "nested": {"Password": "p"}}) == {"API-Key": MASK, "nested": {"Password": MASK}}
    assert luhn_ok("79927398713") and not luhn_ok("79927398710")


def test_overhead_is_small():
    event = {"event": "signup.received", "body": {"name": "Jane", "email": "jane@example.com", "password": "x",
                                                  "card_number": "4111 1111 1111 1111"}, "status": 201}
    n = 2_000
    start = time.perf_counter()
    for _ in range(n):
        redact_event(None, None, event)
    per_line_us = (time.perf_counter() - start) / n * 1e6
    assert per_line_us < 500  # about 7 us on a workstation; generous for shared CI runners


def test_health_and_module_configuration(monkeypatch, tmp_path):
    import importlib

    import logs_redaction.app as module

    monkeypatch.setenv("LOG_FILE", str(tmp_path / "a.log"))
    monkeypatch.setenv("REDACT", "0")
    module = importlib.reload(module)
    assert TestClient(module.app).get("/healthz").json() == {"status": "ok"}
    assert TestClient(module.app).get("/search", params={"email": "a@example.com"}).json() == {"results": 0}
    structlog.reset_defaults()
