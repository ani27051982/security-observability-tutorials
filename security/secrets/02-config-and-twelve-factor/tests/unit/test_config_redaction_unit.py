"""Unit tests for log redaction and the app: secrets never reach a log line or an HTTP response.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import io
import logging
import os
import socket
import subprocess
import sys
import time
import urllib.request

import pytest
from fastapi.testclient import TestClient

from secrets_config12f import redact
from secrets_config12f.app import create_app
from secrets_config12f.settings import Settings


def capture(values):
    stream = io.StringIO()
    logger = logging.getLogger(f"t{id(stream)}")
    logger.propagate = False
    logger.addHandler(logging.StreamHandler(stream))
    logger.setLevel(logging.INFO)
    redact.install(values, logger)
    return logger, stream


def test_known_values_and_patterns_are_masked(fake):
    pw = fake["db_password"]
    text = redact.redact(f"user=orders password={pw} url=postgresql://orders:{pw}@db/orders token: abc123 "
                         f"Authorization: Bearer eyJhbGciOi.x.y api_key=other-value", [pw, "", "abc"])
    assert pw not in text and "abc123" not in text and "eyJhbGciOi" not in text and "other-value" not in text
    assert "postgresql://orders:[REDACTED]@db/orders" in text and "Bearer [REDACTED]" in text
    assert redact.redact("nothing here", [pw]) == "nothing here"


@pytest.mark.parametrize("line", [
    "ORDERS_DB_PASSWORD={v}",
    "db_password={v}",
    'password="{v}"',
    'password="with \\"quotes\\" {v}"',
    'cut off: password="{v}',
    '{{"user": "orders", "password": "{v}"}}',
    "{{'client_secret': 'two words {v}'}}",
    "token: Bearer {v}",
    "\u4ee4\u724cBearer {v}",  # right after a letter of another alphabet
    "redis://:{v}@cache:6379/0",  # no user name, the usual form for Redis
    "clone https://{v}@github.com/acme/orders.git",  # no password, the usual form for a Git token
])
def test_patterns_catch_values_nobody_registered(line, fake):
    text = redact.redact(line.format(v=fake["db_password"]), [])
    assert fake["db_password"] not in text and redact.MASK in text


def test_a_long_password_in_a_url_is_masked_and_a_user_name_beside_it_stays():
    iam_token = "db:5432/?Action=connect&X-Amz-Security-Token=" + "A1b2" * 500  # AWS RDS IAM: over 1,000 characters
    assert redact.redact(f"postgresql://orders:{iam_token}@db/orders", []) == "postgresql://orders:[REDACTED]@db/orders"
    assert redact.redact("GET https://api.example/users/a@b?x=c@d", []) == "GET https://api.example/users/a@b?x=c@d"


def test_redacting_a_long_line_takes_linear_time():
    started = time.process_time()
    for piece in ("://a:x", "://a:", "://a", "password", 'password="', "password  "):
        redact.redact(piece * 8000, [])
    redact.redact('password="' + "\\x" * 50_000, [])
    assert time.process_time() - started < 1.0  # a pattern that rescans the line needs several seconds


def test_filter_covers_args_and_exceptions(fake):
    logger, stream = capture([fake["db_password"]])
    logger.info("login with %s", fake["db_password"])
    try:
        raise ValueError(f"bad password {fake['db_password']}")
    except ValueError:
        logger.exception("failed")
    out = stream.getvalue()
    assert fake["db_password"] not in out
    assert out.count("[REDACTED]") == 2 and "Traceback" in out and "ValueError: bad password [REDACTED]" in out


def test_process_wide_install_keeps_arguments_and_replaces_itself(fake, caplog):
    pw = fake["db_password"]
    redact.install(["first-value-1234"])
    redact.install([pw])  # a second start in one process: the new values, not both filters
    log = logging.getLogger("uvicorn.access.like")
    log.warning("%s asked for %s, status %d", "127.0.0.1", f"/orders?q={pw}", 200)
    log.warning("first-value-1234 %(user)s", {"user": pw})
    log.warning("login failed: %s", ValueError(pw))
    logging.getLogger("uvicorn.access").warning('%s - "%s %s HTTP/%s" %d', "127.0.0.1", "GET", "/config?password=", "1.1", 200)
    access, mapping, error, empty = caplog.records
    assert access.args == ("127.0.0.1", "/orders?q=[REDACTED]", 200)
    assert mapping.getMessage() == "first-value-1234 [REDACTED]" and error.getMessage() == "login failed: [REDACTED]"
    assert empty.args == ("127.0.0.1", "GET", "/config?password=", "1.1", 200)  # HTTP/1.1 is not the password


def test_a_wrong_format_string_does_not_break_the_caller(fake, monkeypatch):
    monkeypatch.setattr(logging, "raiseExceptions", False)
    monkeypatch.setattr(logging.getLogger(), "handlers", [])
    redact.install([fake["db_password"]])
    logging.getLogger("orders").warning("%d items", "three")  # logging's own rule: never raise into the app


def settings(fake):
    return Settings(db_password=fake["db_password"], payments_api_key=fake["payments_api_key"])


def test_app_masks_secrets_in_responses_and_logs(fake, caplog):
    caplog.set_level(logging.WARNING, logger="orders")
    with TestClient(create_app(settings(fake))) as client:
        assert client.get("/healthz").json() == {"status": "ok"}
        cfg = client.get("/config").json()
    assert cfg["db_password"] == "**********" and cfg["payments_api_key"] == "**********"
    logged = caplog.text
    assert "postgresql://orders:[REDACTED]@127.0.0.1/orders" in logged and fake["db_password"] not in logged


def test_a_served_app_never_prints_a_secret(lesson, fake):
    """The real server, not a TestClient: uvicorn gives the root logger no handler and has its own loggers."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {**os.environ, "ORDERS_DB_PASSWORD": fake["db_password"], "ORDERS_PAYMENTS_API_KEY": fake["payments_api_key"]}
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "secrets_config12f.app:app", "--port", str(port)],
                            cwd=lesson / "python", env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        url = f"http://127.0.0.1:{port}/config?password=typed-into-a-url&key={fake['payments_api_key']}"
        for _ in range(100):
            try:
                assert urllib.request.urlopen(url, timeout=5).status == 200
                break
            except OSError:
                time.sleep(0.1)
        urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz?password=", timeout=5)
    finally:
        proc.terminate()
        out, _ = proc.communicate(timeout=30)
    assert fake["db_password"] not in out and fake["payments_api_key"] not in out and "typed-into-a-url" not in out
    assert "connecting to postgresql://orders:[REDACTED]@127.0.0.1/orders" in out
    assert '"GET /config?password=[REDACTED]&key=[REDACTED] HTTP/1.1" 200' in out  # the access log still works
    assert '"GET /healthz?password= HTTP/1.1" 200' in out and "Logging error" not in out  # no way out of the log


def test_uvicorn_refuses_to_start_without_secrets(lesson, fake):
    env = {k: v for k, v in os.environ.items() if not k.startswith("ORDERS_")}
    env["ORDERS_DB_PASSWORD"] = fake["db_password"]
    proc = subprocess.run([sys.executable, "-m", "uvicorn", "secrets_config12f.app:app", "--port", "0"],
                          cwd=lesson / "python", env=env, capture_output=True, text=True, timeout=60)
    assert proc.returncode != 0
    assert "refusing to start, missing secrets" in proc.stderr and "payments_api_key" in proc.stderr
    assert fake["db_password"] not in proc.stderr + proc.stdout
