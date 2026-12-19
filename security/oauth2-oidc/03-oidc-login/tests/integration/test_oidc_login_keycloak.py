"""Integration: the Python (Authlib) and Java (Spring) apps sign alice in through Keycloak, and log out.

Author: Animesh Kumar Dubey
"""

from pathlib import Path

import httpx
import pytest

from oauth_testkit import (browser_login, claims_of, client_secret, login_form_action, new_browser, query_of,
                           serve_java, user_tokens)
from testkit import serve_python

LESSON = Path(__file__).resolve().parents[2]
REDIRECT = "http://127.0.0.1/callback"


@pytest.fixture(scope="module")
def python_app(keycloak):
    env = {"OIDC_ISSUER": keycloak.issuer, "OIDC_REDIRECT_URI": REDIRECT,
           "OIDC_POST_LOGOUT_REDIRECT_URI": "http://127.0.0.1/logged-out"}
    with serve_python("oidc_login.app:app", cwd=LESSON / "python", env=env) as base:
        yield base


def sign_in(app, browser, user="alice"):
    back = browser_login(browser, app + "/login", user, stop_prefix=REDIRECT)
    cb = browser.get(app + "/callback", params=query_of(back.headers["location"]))
    assert cb.status_code == 302, cb.text
    return browser.get(app + "/me").json()


def test_python_app_signs_alice_in_and_validates_keycloaks_id_token(python_app):
    with new_browser() as browser:
        me = sign_in(python_app, browser)
    assert me["username"] == "alice" and me["email"] == "alice@example.test" and me["name"] == "Alice Demo"
    assert me["acr"] == "1"  # a password login; step-up would raise it


def test_logout_ends_the_keycloak_session_too(python_app):
    with new_browser() as browser:
        sign_in(python_app, browser, "bob")
        to_kc = browser.get(python_app + "/logout").headers["location"]
        assert "id_token_hint=" in to_kc
        back = browser.get(to_kc)
        assert back.status_code == 302 and back.headers["location"].startswith("http://127.0.0.1/logged-out?state=")
        assert browser.get(python_app + "/me").status_code == 401
        # single sign-on is over: the next login shows Keycloak's login form again
        page = browser.get(browser.get(python_app + "/login").headers["location"])
        assert login_form_action(page.text) is not None


def test_a_jwt_access_token_outlives_logout_until_it_expires(keycloak):
    # userinfo asks Keycloak (online), so it sees the logout; a resource server that only checks the
    # signature and exp (lesson 04) keeps accepting the token for up to accessTokenLifespan (300 s)
    t = user_tokens(keycloak, "oidc-web", "carol", secret=client_secret("oidc-web"))
    hdr = {"Authorization": "Bearer " + t["access_token"]}
    assert httpx.get(keycloak.userinfo_url, headers=hdr).status_code == 200
    r = httpx.get(keycloak.logout_url, params={"id_token_hint": t["id_token"],
                                                "post_logout_redirect_uri": "http://127.0.0.1/logged-out"})
    assert r.status_code == 302
    assert httpx.get(keycloak.userinfo_url, headers=hdr).status_code == 401
    r = httpx.post(keycloak.token_url, data={"grant_type": "refresh_token", "refresh_token": t["refresh_token"]},
                   auth=("oidc-web", client_secret("oidc-web")))
    assert (r.status_code, r.json()["error_description"]) == (400, "Session not active")
    claims = claims_of(t["access_token"])
    assert claims["exp"] - claims["iat"] == 300


def test_keycloak_refuses_an_unregistered_post_logout_redirect(keycloak):
    r = httpx.get(keycloak.logout_url, params={"client_id": "oidc-web", "post_logout_redirect_uri": "http://evil.example/"})
    assert r.status_code == 400 and "Invalid redirect uri" in r.text


def test_java_app_signs_alice_in_through_keycloak(keycloak):
    with serve_java(LESSON / "java", f"--app.oidc.issuer={keycloak.issuer}") as app, new_browser() as browser:
        back = browser_login(browser, app + "/oauth2/authorization/keycloak", "alice", stop_prefix=app + "/login/")
        home = browser.get(back.headers["location"])
        assert home.status_code == 302 and home.headers["location"] == "/"
        me = browser.get(app + "/me").json()
    assert me["username"] == "alice" and me["issuer"] == keycloak.issuer
