"""Regression: the redacted form of every leak path, line by line, for a fixed fake corpus.

Author: Animesh Kumar Dubey
"""
import io
import json

from fastapi.testclient import TestClient
from testkit import golden

from logs_redaction.app import configure, create_app
from logs_redaction.redact import redact_text

FIXED = {"email": "jane.doe@example.com", "password": "pw-dev-only-not-a-secret", "card": "4111 1111 1111 1111",
         "card_plain": "5555555555554444", "api_token": "tok-dev-only-not-a-secret",
         "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1LTQyIn0.dev-only-signature", "db_password": "dbpw-dev-only"}


def test_redacted_lines():
    from test_redaction_unit import drive  # same requests as the unit test

    out = io.StringIO()
    configure(out, redact=True)
    drive(TestClient(create_app()), FIXED)
    lines = []
    for line in out.getvalue().splitlines():
        e = json.loads(line)
        if "exception" in e:
            e["exception"] = e["exception"].strip().splitlines()[-1]
        lines.append(e)
    golden(__file__, "redacted_lines.json", lines)


def test_pattern_table():
    samples = ["mail jane.doe@example.com", "card 4111 1111 1111 1111", "order 1234567890123456",
               "Authorization: Bearer abcdefgh12345678", "postgresql://orders:dbpw@db:5432/orders",
               "GET /search?email=a@example.com&token=xyz HTTP/1.1", f"jwt {FIXED['jwt']}",
               "trace 4bf92f3577b34da6a3ce929d0e0e4736", "at 2026-12-19T10:00:00Z"]
    golden(__file__, "pattern_table.json", {s: redact_text(s) for s in samples})
