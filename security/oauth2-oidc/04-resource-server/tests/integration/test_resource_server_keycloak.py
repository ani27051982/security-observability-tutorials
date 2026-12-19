"""Integration: Keycloak issues the tokens; the Python and Java resource servers validate them via JWKS.

Author: Animesh Kumar Dubey

``orders-reader`` may ask for ``orders.read``, ``orders-writer`` for both scopes; the scopes carry
an audience mapper that adds ``orders-api`` to ``aud``. Without the scope there is no audience.
"""

from pathlib import Path

import httpx
import pytest

from oauth_testkit import claims_of, client_secret, serve_java, service_token, user_tokens
from testkit import serve_python

LESSON = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def tokens(keycloak):
    return {
        "reader": service_token(keycloak, "orders-reader", "orders.read")["access_token"],
        "writer": service_token(keycloak, "orders-writer", "orders.read orders.write")["access_token"],
        "no_audience": service_token(keycloak, "orders-reader")["access_token"],
        "id_token": user_tokens(keycloak, "oidc-web", "alice", secret=client_secret("oidc-web"))["id_token"],
    }


@pytest.fixture(scope="module", params=["python", "java"])
def api(request, keycloak):
    if request.param == "python":
        with serve_python("oauth_resource_server.api:app", cwd=LESSON / "python",
                          env={"RS_ISSUER": keycloak.issuer}) as base:
            yield base
    else:
        with serve_java(LESSON / "java", f"--app.rs.issuer={keycloak.issuer}") as base:
            yield base


def call(api, token, method="GET"):
    return httpx.request(method, api + "/orders", headers={"Authorization": f"Bearer {token}"},
                         json={"item": "pen"} if method == "POST" else None, timeout=20)


def test_keycloak_puts_the_audience_in_only_when_the_scope_is_granted(tokens):
    assert "orders-api" in claims_of(tokens["reader"])["aud"]
    assert claims_of(tokens["no_audience"])["aud"] == "account"
    assert claims_of(tokens["id_token"])["typ"] == "ID"


def test_reader_reads_and_cannot_write(api, tokens):
    assert call(api, tokens["reader"]).status_code == 200
    r = call(api, tokens["reader"], "POST")
    assert r.status_code == 403 and "insufficient_scope" in r.headers["www-authenticate"]


def test_writer_writes(api, tokens):
    r = call(api, tokens["writer"], "POST")
    assert r.status_code == 201


@pytest.mark.parametrize("which", ["no_audience", "id_token"])
def test_tokens_not_meant_for_this_api_are_refused(api, tokens, which):
    r = call(api, tokens[which])
    assert r.status_code == 401 and 'error="invalid_token"' in r.headers["www-authenticate"]


def test_a_tampered_token_is_refused(api, tokens):
    head, payload, sig = tokens["reader"].split(".")
    tampered = ".".join([head, payload, sig[:-4] + ("AAAA" if not sig.endswith("AAAA") else "BBBB")])
    assert call(api, tampered).status_code == 401


def test_keycloak_refuses_a_scope_the_client_was_not_given(keycloak):
    r = httpx.post(keycloak.token_url, data={"grant_type": "client_credentials", "scope": "orders.write"},
                   auth=("orders-reader", client_secret("orders-reader")))
    assert r.status_code == 400 and r.json() == {"error": "invalid_scope", "error_description": "Invalid scopes: orders.write"}
