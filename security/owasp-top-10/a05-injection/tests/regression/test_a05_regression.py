"""Recorded A05 outcomes on SQLite: the attack matrix of both apps (what leaked, what each answered).

Author: Animesh Kumar Dubey

The integration test holds the PostgreSQL runs to the same file.
"""

from __future__ import annotations

import shutil

import owasp_a05_attacks as attacks
import pytest
from fastapi.testclient import TestClient
from owasp_a05_fixed import app as fixed
from owasp_a05_vuln import app as vuln
from testkit import golden


@pytest.mark.skipif(shutil.which("getent") is None, reason="getent (glibc) is Linux-only")
def test_attack_matrix():
    passwords = {"admin": "admin-test-pw-1", "alice": "alice-test-pw-1"}
    golden(__file__, "attack_matrix.json", {
        kind: attacks.run_all(TestClient(module.create_app(passwords=dict(passwords))), {})
        for kind, module in (("vulnerable", vuln), ("fixed", fixed))})
