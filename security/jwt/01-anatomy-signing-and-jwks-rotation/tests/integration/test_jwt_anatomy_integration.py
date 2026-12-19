"""Integration: real issuer and resource-server processes, Python and Java, verifying each other.

Author: Animesh Kumar Dubey

* a Python issuer and a separate Python resource server that only knows the issuer's JWKS URL:
  rotation over HTTP keeps old and new tokens valid, a forced purge kills the old one;
* the Java app verifies Python-issued tokens and the Python app verifies Java-issued tokens,
  through each other's ``/.well-known/jwks.json``: the JWK format is the contract, not the library.
"""

from pathlib import Path

import pytest
from testkit import http, serve_python

from jwt_lab_support import lesson_python, serve_java

LESSON = Path(__file__).resolve().parents[2]
PY = lesson_python(__file__)


@pytest.fixture(scope="module")
def py_issuer():
    with serve_python("jwt_anatomy.api:app", cwd=PY, env={"LAB_ADMIN": "1", "JWKS_CACHE_TTL": "0",
                                                         "JWT_ALG": "ES256"}) as base:
        yield base


@pytest.fixture(scope="module")
def java_issuer():
    with serve_java(LESSON, {"lab.alg": "RS256", "lab.issuer": "https://java-issuer.lab.test"}) as base:
        yield base


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_rotation_over_http_with_a_separate_resource_server(py_issuer):
    with serve_python("jwt_anatomy.api:app", cwd=PY, env={"JWKS_URL": f"{py_issuer}/.well-known/jwks.json",
                                                         "VERIFIER_CACHE_TTL": "0"}) as resource:
        _, old = http("POST", f"{py_issuer}/token", {"sub": "alice"})
        _, states = http("POST", f"{py_issuer}/admin/rotate")
        assert old["kid"] in states["retiring"]
        _, new = http("POST", f"{py_issuer}/token", {"sub": "alice"})
        assert new["kid"] != old["kid"]
        for tok in (old, new):
            code, body = http("GET", f"{resource}/me", headers=bearer(tok["access_token"]))
            assert (code, body["kid"]) == (200, tok["kid"])
        http("POST", f"{py_issuer}/admin/purge", {"force": True})
        code, _ = http("GET", f"{resource}/me", headers=bearer(old["access_token"]))
        assert code == 401
        assert http("GET", f"{resource}/me", headers=bearer(new["access_token"]))[0] == 200


def test_java_verifies_python_tokens(py_issuer):
    props = {"lab.jwks-url": f"{py_issuer}/.well-known/jwks.json", "lab.trusted-issuer": "https://issuer.lab.test",
             "lab.verifier-cache-ttl": "0"}
    with serve_java(LESSON, props) as java_resource:
        _, tok = http("POST", f"{py_issuer}/token", {"sub": "from-python"})
        code, body = http("GET", f"{java_resource}/me", headers=bearer(tok["access_token"]))
        assert (code, body["sub"]) == (200, "from-python")
        tampered = tok["access_token"][:-4] + ("AAAA" if not tok["access_token"].endswith("AAAA") else "BBBB")
        assert http("GET", f"{java_resource}/me", headers=bearer(tampered))[0] == 401


def test_python_verifies_java_tokens(java_issuer):
    with serve_python("jwt_anatomy.api:app", cwd=PY, env={"JWKS_URL": f"{java_issuer}/.well-known/jwks.json",
                                                         "TRUSTED_ISSUER": "https://java-issuer.lab.test"}) as res:
        code, jwks = http("GET", f"{java_issuer}/.well-known/jwks.json")
        assert code == 200 and {k["alg"] for k in jwks["keys"]} == {"RS256"}
        _, tok = http("POST", f"{java_issuer}/token", {"sub": "from-java"})
        code, body = http("GET", f"{res}/me", headers=bearer(tok["access_token"]))
        assert (code, body["sub"], body["iss"]) == (200, "from-java", "https://java-issuer.lab.test")
