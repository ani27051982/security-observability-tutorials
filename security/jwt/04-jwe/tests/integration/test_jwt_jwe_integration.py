"""Integration: one issuer (the test), two recipients (the Python and Java apps) over HTTP.

Author: Animesh Kumar Dubey

The test plays the identity provider: it signs with its own ES256 key, fetches each app's
public encryption key from ``/.well-known/jwks.json`` and encrypts to it. Both apps are started
trusting only the test's signing key. A nested token from joserfc opens in nimbus and vice versa
for the format; an unsigned JWE encrypted to the same public key opens on ``/naive/me`` only.
"""

import json
import time
from pathlib import Path

import pytest
from joserfc.jwk import ECKey
from testkit import http, serve_python

from jwt_jwe import nested
from jwt_lab_support import lesson_python, serve_java

LESSON = Path(__file__).resolve().parents[2]
ISSUER = nested.Issuer(ECKey.generate_key("P-256", parameters={"kid": "idp-1"}))


@pytest.fixture(scope="module", params=["python", "java"])
def app(request):
    jwk = json.dumps(ISSUER.public_jwk())
    if request.param == "python":
        with serve_python("jwt_jwe.api:app", cwd=lesson_python(__file__), env={"TRUSTED_ISSUER_JWK": jwk}) as base:
            yield base
    else:
        with serve_java(LESSON, {"lab.trusted-issuer-jwk": jwk}) as base:
            yield base


def claims(**extra):
    now = int(time.time())
    return {"iss": nested.ISSUER, "aud": nested.AUDIENCE, "sub": "alice", "email": "alice@example.test",
            "iat": now, "exp": now + 300, **extra}


def call(app, path, token):
    return http("GET", app + path, headers={"Authorization": f"Bearer {token}"})


def test_nested_token_from_an_outside_issuer(app):
    _, jwks = http("GET", f"{app}/.well-known/jwks.json")
    enc = jwks["keys"][0]
    assert enc["use"] == "enc" and "d" not in enc
    token = nested.issue_nested(ISSUER, enc, claims())
    code, body = call(app, "/strict/me", token)
    assert (code, body["email"]) == (200, "alice@example.test")


def test_unsigned_jwe_opens_only_the_naive_door(app):
    _, jwks = http("GET", f"{app}/.well-known/jwks.json")
    forged = nested.encrypt(json.dumps(claims(sub="attacker", role="admin")), jwks["keys"][0], cty=None)
    code, body = call(app, "/naive/me", forged)
    assert (code, body["role"]) == (200, "admin")
    assert call(app, "/strict/me", forged)[0] == 401


def test_the_apps_own_tokens_are_not_trusted_when_another_issuer_is_configured(app):
    _, tok = http("POST", f"{app}/token", {"sub": "alice"})
    assert call(app, "/strict/me", tok["access_token"])[0] == 401
