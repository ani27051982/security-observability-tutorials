"""Recorded A04 outcomes: the attack matrix of both apps and the stored formats of one password.

Author: Animesh Kumar Dubey

The integration test compares the live uvicorn and Spring Boot servers with ``attack_matrix.json``
(except the generator name, which differs by language).
"""

from __future__ import annotations

import os

import owasp_a04_attacks as attacks
from fastapi.testclient import TestClient
from owasp_a04_fixed import app as fixed
from owasp_a04_vuln import app as vuln
from testkit import golden


def test_attack_matrix():
    matrix = {
        "vulnerable": attacks.run_http(lambda: TestClient(vuln.create_app()), {}),
        "fixed": attacks.run_http(lambda: TestClient(fixed.create_app(key=os.urandom(32))), {}),
    }
    golden(__file__, "attack_matrix.json", matrix)


def test_stored_formats():
    v, f = vuln.hash_password("Summer2026!"), fixed.hash_password("Summer2026!")
    golden(__file__, "stored_formats.json", {
        "md5": v, "md5_length": len(v),
        "argon2id_prefix": f.split("$")[1:4], "argon2id_salt_b64_chars": len(f.split("$")[4]),
        "argon2id_hash_b64_chars": len(f.split("$")[5]),
    })
