"""Records the A07 attacks against both login services and compares the outcomes with golden/.

Author: Animesh Kumar Dubey

Stable fields only: status codes, error messages, cookie attributes (the session id itself is
replaced by a placeholder). Timing is not recorded here; the unit tests measure it.
"""

import re
from collections import Counter

from fastapi.testclient import TestClient
from testkit import golden

import owasp_a07_fixed.app as fixed_app
import owasp_a07_vuln.app as vuln_app

USERS = {"alice": "correct-horse-battery-staple-9", "bob": "Password1"}
COMBOS = [(f"user{i:02d}", "hunter2") for i in range(20)] + [("alice", f"guess{i}") for i in range(4)] + [("bob", "Password1")]

T0 = 1_767_225_600.0  # 2026-01-01T00:00:00Z


def guess_codes(c):
    """The attacker has alice's password: 6 logins, 5 wrong codes after each, then the right code."""
    alice = c.app.state.accounts["alice"]
    alice.totp_secret = b"12345678901234567890"  # the RFC 6238 test key, so the codes are the same on every run
    valid = {vuln_app.totp(alice.totp_secret, T0 + drift) for drift in (-30, 0, 30)}
    wrong = [code for code in (f"{i:06d}" for i in range(33)) if code not in valid][:30]
    answers = []
    for i, code in enumerate(wrong):
        if i % 5 == 0:
            c.post("/login", json={"username": "alice", "password": USERS["alice"]})
        answers.append(c.post("/mfa", json={"code": code}))
    right = c.post("/mfa", json={"code": vuln_app.totp(alice.totp_secret, T0)})
    return {"wrong_code_statuses": dict(Counter(str(r.status_code) for r in answers)),
            "retry_after": answers[-1].headers.get("retry-after"), "right_code_after_30_guesses": right.status_code}


def run(side, module):
    base = "https://testserver" if side == "fixed" else "http://testserver"
    new = lambda: TestClient(module.create_app(users=USERS, clock=lambda: T0, scrypt_p=1), base_url=base)  # noqa: E731
    c = new()
    stuffing = [c.post("/login", json={"username": u, "password": p}) for u, p in COMBOS]
    c = new()
    first = c.post("/login", json={"username": "alice", "password": USERS["alice"]})
    set_cookie = re.sub(r"=[A-Za-z0-9_\-]{16,}", "=<id>", first.headers.get("set-cookie", ""))
    me_after_password = c.get("/me").status_code
    weak = {pw: c.post("/register", json={"username": f"u{i}", "password": pw}).status_code
            for i, pw in enumerate(["123456", "Password123!", "plum-tractor-anvil-77"])}
    return {
        "code_guessing_with_the_password": guess_codes(new()),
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
