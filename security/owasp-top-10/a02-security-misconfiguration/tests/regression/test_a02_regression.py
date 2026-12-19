"""Recorded A02 outcomes: the check matrix and the exact response headers of both apps.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import secrets

import owasp_a02_attacks as attacks
from fastapi.testclient import TestClient
from owasp_a02_fixed import app as fixed
from owasp_a02_vuln import app as vuln
from testkit import golden

VOLATILE = {"date", "content-length", "server"}


def _apps(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("db_password=dev-only-not-a-secret\n")
    ctx = {"secret_file": secret, "payment_key": "pk_test_" + secrets.token_hex(12)}
    env = {"OWASP_A02_PAYMENT_API_KEY": ctx["payment_key"]}
    apps = {"vulnerable": vuln.create_app(env),
            "fixed": fixed.create_app({**env, "OWASP_A02_ADMIN_PASSWORD": secrets.token_urlsafe(24)})}
    return ctx, {k: TestClient(a, raise_server_exceptions=False) for k, a in apps.items()}


def test_check_matrix(tmp_path):
    ctx, clients = _apps(tmp_path)
    golden(__file__, "check_matrix.json", {k: attacks.run_all(c, ctx) for k, c in clients.items()})


def test_response_headers(tmp_path):
    _, clients = _apps(tmp_path)
    recorded = {}
    for kind, c in clients.items():
        recorded[kind] = {path: {k: v for k, v in sorted(c.get(path).headers.items()) if k not in VOLATILE}
                          for path in ("/", "/api/orders/1")}
    golden(__file__, "response_headers.json", recorded)
