"""Recorded A01 outcomes: the attack matrix (status codes, what leaked) and the fixed app's security events.

Author: Animesh Kumar Dubey

The integration tests compare the live uvicorn and Spring Boot servers with the same
``attack_matrix.json``, so the four implementations are held to one recorded answer.
"""

from __future__ import annotations

import json
import logging
import secrets

import owasp_a01_attacks as attacks
from fastapi.testclient import TestClient
from owasp_a01_fixed import app as fixed
from owasp_a01_vuln import app as vuln
from testkit import golden


def _world(tmp_path):
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "welcome.txt").write_text("Public help text.\n")
    (tmp_path / "secret.txt").write_text("db_password=dev-only-not-a-secret\n")
    pw = {n: secrets.token_urlsafe(12) for n in ("alice", "bob", "carol", "admin")}
    return docs, pw, ",".join(f"{n}:{p}:{'admin' if n == 'admin' else 'user'}" for n, p in pw.items())


def test_attack_matrix(tmp_path):
    docs, pw, spec = _world(tmp_path)
    matrix = {}
    for kind, module in (("vulnerable", vuln), ("fixed", fixed)):
        def make(module=module):
            return TestClient(module.create_app(users=module.parse_users(spec), docs_dir=docs))
        matrix[kind] = attacks.run_all(make, ("alice", pw["alice"]))
    golden(__file__, "attack_matrix.json", matrix)


def test_security_events(tmp_path, caplog):
    docs, pw, spec = _world(tmp_path)
    with caplog.at_level(logging.WARNING, logger="owasp_a01_fixed.security"):
        attacks.run_all(lambda: TestClient(fixed.create_app(users=fixed.parse_users(spec), docs_dir=docs)),
                        ("alice", pw["alice"]))
    golden(__file__, "security_events.json", [json.loads(r.getMessage()) for r in caplog.records])
