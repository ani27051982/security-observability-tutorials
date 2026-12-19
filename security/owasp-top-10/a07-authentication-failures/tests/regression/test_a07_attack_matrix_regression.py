"""Records the A07 attacks against both login services and compares the outcomes with golden/.

Author: Animesh Kumar Dubey

Stable fields only: status codes, error messages, cookie attributes (the session id itself is
replaced by a placeholder). Timing is not recorded here; the unit tests measure it.
"""

import re

from fastapi.testclient import TestClient
from testkit import golden

import owasp_a07_fixed.app as fixed_app
import owasp_a07_vuln.app as vuln_app

USERS = {"alice": "correct-horse-battery-staple-9", "bob": "Password1"}
COMBOS = [(f"user{i:02d}", "hunter2") for i in range(20)] + [("alice", f"guess{i}") for i in range(4)] + [("bob", "Password1")]


def run(side, module):
    base = "https://testserver" if side == "fixed" else "http://testserver"
    new = lambda: TestClient(module.create_app(users=USERS, clock=lambda: 1_767_225_600.0, scrypt_p=1), base_url=base)  # noqa: E731
    c = new()
    stuffing = [c.post("/login", json={"username": u, "password": p}) for u, p in COMBOS]
    c = new()
    first = c.post("/login", json={"username": "alice", "password": USERS["alice"]})
    set_cookie = re.sub(r"=[A-Za-z0-9_\-]{16,}", "=<id>", first.headers.get("set-cookie", ""))
    me_after_password = c.get("/me").status_code
    weak = {pw: c.post("/register", json={"username": f"u{i}", "password": pw}).status_code
            for i, pw in enumerate(["123456", "Password123!", "plum-tractor-anvil-77"])}
    return {
        "stuffing": {"statuses": [r.status_code for r in stuffing],
                     "messages": sorted({r.json()["detail"] for r in stuffing if r.status_code != 200}),
                     "bob_compromised": any(r.status_code == 200 for r in stuffing)},
        "login_set_cookie": set_cookie,
        "me_with_password_only": me_after_password,
        "register": weak,
    }


def test_attack_matrix_matches_golden():
    matrix = {"vulnerable": run("vulnerable", vuln_app), "fixed": run("fixed", fixed_app)}
    golden(__file__, "attack_matrix.json", matrix)
