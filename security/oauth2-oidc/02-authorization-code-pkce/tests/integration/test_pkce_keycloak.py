"""Integration: the hand-written client against Keycloak, and the same attacks against Keycloak's checks.

Author: Animesh Kumar Dubey

``flows-web`` requires PKCE S256; ``flows-legacy`` is the same public app without that setting.
The client app runs as a real process (uvicorn) and signs alice in through Keycloak's login page.
"""

import urllib.parse
from pathlib import Path

import httpx
import pytest

from oauth_testkit import browser_login, new_browser, pkce_pair, query_of
from testkit import serve_python

PYTHON = Path(__file__).resolve().parents[2] / "python"
REDIRECT = "http://127.0.0.1/callback"


def authorize(kc, client, challenge=None, redirect_uri=REDIRECT, state="s"):
    p = {"response_type": "code", "client_id": client, "redirect_uri": redirect_uri, "scope": "openid", "state": state}
    if challenge:
        p |= {"code_challenge": challenge, "code_challenge_method": "S256"}
    return kc.auth_url + "?" + urllib.parse.urlencode(p)


def code_for(kc, client, challenge=None):
    with new_browser() as b:
        return query_of(browser_login(b, authorize(kc, client, challenge), "alice").headers["location"])["code"]


def redeem(kc, code, client, verifier=None, redirect_uri=REDIRECT):
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri, "client_id": client}
    if verifier:
        form["code_verifier"] = verifier
    r = httpx.post(kc.token_url, data=form, timeout=20)
    return r.status_code, r.json().get("error_description", "tokens issued")


@pytest.fixture(scope="module")
def client_app(keycloak):
    env = {"KEYCLOAK_URL": keycloak.base, "CLIENT_ID": "flows-web", "REDIRECT_URI": REDIRECT}
    with serve_python("oauth_pkce.serve:app", cwd=PYTHON, env=env) as base:
        yield base


def test_the_client_signs_alice_in_through_keycloak(client_app):
    with new_browser() as browser:
        back = browser_login(browser, client_app + "/login", "alice", stop_prefix=REDIRECT)
        q = query_of(back.headers["location"])
        # the browser follows the redirect to the client's callback (the app listens on its own port)
        cb = browser.get(client_app + "/callback", params=q)
        assert cb.status_code == 302 and cb.headers["location"] == "/me"
        assert browser.get(client_app + "/me").json()["name"] == "alice"


def test_a_forged_callback_is_refused_by_the_state_check(client_app):
    with new_browser() as browser:
        r = browser.get(client_app + "/callback", params={"code": "attackers-code", "state": "attackers-state"})
    assert r.status_code == 400 and r.json()["error"].startswith("state mismatch")


def test_keycloak_refuses_codes_without_the_right_verifier(keycloak):
    verifier, challenge = pkce_pair()
    assert redeem(keycloak, code_for(keycloak, "flows-web", challenge), "flows-web") == \
        (400, "PKCE code verifier not specified")
    assert redeem(keycloak, code_for(keycloak, "flows-web", challenge), "flows-web", pkce_pair()[0]) == \
        (400, "PKCE verification failed: Code mismatch")
    code = code_for(keycloak, "flows-web", challenge)
    assert redeem(keycloak, code, "flows-web", verifier) == (200, "tokens issued")
    assert redeem(keycloak, code, "flows-web", verifier) == (400, "Code not valid")  # single use


def test_an_intercepted_code_works_only_against_the_client_without_pkce(keycloak):
    # the malicious app knows the public client_id and the redirect URI; it never saw a verifier
    assert redeem(keycloak, code_for(keycloak, "flows-legacy"), "flows-legacy") == (200, "tokens issued")
    _, challenge = pkce_pair()
    assert redeem(keycloak, code_for(keycloak, "flows-legacy", challenge), "flows-legacy") == \
        (400, "PKCE code verifier not specified")


def test_keycloak_refuses_the_pkce_downgrade(keycloak):
    verifier, _ = pkce_pair()
    assert redeem(keycloak, code_for(keycloak, "flows-legacy"), "flows-legacy", verifier) == \
        (400, "PKCE code verifier specified but challenge not present in authorization")


def test_the_token_request_must_repeat_the_exact_redirect_uri_and_client(keycloak):
    verifier, challenge = pkce_pair()
    assert redeem(keycloak, code_for(keycloak, "flows-web", challenge), "flows-web", verifier,
                  redirect_uri="http://127.0.0.1:5555/callback") == (400, "Incorrect redirect_uri")
    assert redeem(keycloak, code_for(keycloak, "flows-web", challenge), "flows-legacy", verifier) == \
        (400, "Auth error: Found different client_id in clientSession")


@pytest.mark.parametrize("uri", [
    "http://127.0.0.1/callback.evil.example/steal",
    "http://127.0.0.1/callback/../steal",
    "http://127.0.0.1@evil.example/callback",
    "http://evil.example/callback",
])
def test_keycloak_shows_an_error_page_instead_of_redirecting_to_an_unregistered_uri(keycloak, uri):
    _, challenge = pkce_pair()
    r = httpx.get(authorize(keycloak, "flows-web", challenge, redirect_uri=uri), timeout=20)
    assert r.status_code == 400 and "location" not in r.headers
    assert "Invalid parameter: redirect_uri" in r.text
