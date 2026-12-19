"""Integration: the attacker only talks HTTP to the running Python and Java apps.

Author: Animesh Kumar Dubey

The attacker downloads the public key and robots.txt from the server, forges four tokens, and
gets ``role: admin`` from both naive endpoints of both implementations; the strict endpoints
answer 401 to every forgery and 200 to a real token.
"""

from pathlib import Path

import pytest
from testkit import http, serve_python

from jwt_lab_support import lesson_python, serve_java
from jwt_pitfalls import attacks

LESSON = Path(__file__).resolve().parents[2]
ADMIN = {"iss": "https://issuer.lab.test", "aud": "orders-api", "sub": "attacker", "role": "admin"}


@pytest.fixture(scope="module", params=["python", "java"])
def app(request):
    if request.param == "python":
        with serve_python("jwt_pitfalls.api:app", cwd=lesson_python(__file__)) as base:
            yield base
    else:
        with serve_java(LESSON) as base:
            yield base


def get_text(url):
    import urllib.request

    with urllib.request.urlopen(url, timeout=10) as r:
        return r.read()


def test_forgeries_from_public_material(app):
    pem = get_text(f"{app}/.well-known/public.pem")
    robots = get_text(f"{app}/static/robots.txt")
    forged = {
        "/naive/me": [attacks.alg_none(ADMIN), attacks.alg_confusion(pem, ADMIN), attacks.kid_sql_injection(ADMIN)],
        "/naive-files/me": [attacks.kid_path_traversal(robots, ADMIN)],
    }
    for path, tokens in forged.items():
        for token in tokens:
            code, body = http("GET", app + path, headers={"Authorization": f"Bearer {token}"})
            assert (code, body["role"]) == (200, "admin"), (path, token[:40])
            code, _ = http("GET", f"{app}/strict/me", headers={"Authorization": f"Bearer {token}"})
            assert code == 401


def test_a_real_token_passes_strict(app):
    _, tok = http("POST", f"{app}/token", {"sub": "alice"})
    code, body = http("GET", f"{app}/strict/me", headers={"Authorization": f"Bearer {tok['access_token']}"})
    assert (code, body["sub"], body["role"]) == (200, "alice", "user")
