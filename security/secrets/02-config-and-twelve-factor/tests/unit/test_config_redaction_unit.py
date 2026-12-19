"""Unit tests for log redaction and the app: secrets never reach a log line or an HTTP response.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import io
import logging
import os
import subprocess
import sys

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
    for h in logging.getLogger().handlers:  # leave the root logger as we found it
        h.filters.clear()
    logging.getLogger().filters.clear()


def test_uvicorn_refuses_to_start_without_secrets(lesson, fake):
    env = {k: v for k, v in os.environ.items() if not k.startswith("ORDERS_")}
    env["ORDERS_DB_PASSWORD"] = fake["db_password"]
    proc = subprocess.run([sys.executable, "-m", "uvicorn", "secrets_config12f.app:app", "--port", "0"],
                          cwd=lesson / "python", env=env, capture_output=True, text=True, timeout=60)
    assert proc.returncode != 0
    assert "refusing to start, missing secrets" in proc.stderr and "payments_api_key" in proc.stderr
    assert fake["db_password"] not in proc.stderr + proc.stdout
