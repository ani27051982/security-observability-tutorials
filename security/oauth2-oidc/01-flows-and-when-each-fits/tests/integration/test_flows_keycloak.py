"""Integration: every grant against Keycloak 26.8.3, configured the OAuth 2.1 way, works or is refused.

Author: Animesh Kumar Dubey

The realm (``../../_realm``) has one client per kind of app:
``flows-web`` (public, PKCE S256 required), ``flows-service`` (confidential, service account),
``flows-tv`` (public, device grant), and ``flows-legacy``: the same browser app with implicit and
password still switched on, to show what the switches let through.
"""

import time
import urllib.parse

import httpx

from oauth_testkit import (DEMO_PASSWORD, answer_consent, browser_login, claims_of, client_secret, new_browser,
                           pkce_pair, query_of)
from oauth_flows import grants
from oauth_flows.device import poll_for_token

REDIRECT = "http://127.0.0.1/callback"


def token(kc, form, auth=None):
    r = httpx.post(kc.token_url, data=form, auth=auth, timeout=20)
    return r.status_code, r.json()


def fragment_of(location):
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(location).fragment))


def test_authorization_code_with_pkce_works_for_the_public_client(keycloak):
    verifier, challenge = pkce_pair()
    url = grants.authorize_url(keycloak.auth_url, "flows-web", REDIRECT, "openid", "st-1", code_challenge=challenge)
    with new_browser() as b:
        q = query_of(browser_login(b, url, "alice").headers["location"])
    assert q["state"] == "st-1" and q["iss"] == keycloak.issuer  # RFC 9207: the issuer comes back too
    status, body = token(keycloak, grants.code_exchange(q["code"], REDIRECT, "flows-web", verifier))
    assert status == 200 and body["token_type"] == "Bearer"
    assert claims_of(body["access_token"])["azp"] == "flows-web"


def test_a_loopback_redirect_may_use_any_port(keycloak):
    # RFC 8252 section 7.3: native apps listen on an ephemeral port; Keycloak ignores the port of 127.0.0.1
    _, challenge = pkce_pair()
    url = grants.authorize_url(keycloak.auth_url, "flows-web", "http://127.0.0.1:49152/callback", "openid", "s",
                               code_challenge=challenge)
    with new_browser() as b:
        resp = browser_login(b, url, "alice")
    assert resp.headers["location"].startswith("http://127.0.0.1:49152/callback?")


def test_without_pkce_the_request_is_refused(keycloak):
    url = grants.authorize_url(keycloak.auth_url, "flows-web", REDIRECT, "openid", "s")
    r = httpx.get(url)
    q = query_of(r.headers["location"])
    assert (q["error"], q["error_description"]) == ("invalid_request", "Missing parameter: code_challenge_method")


def test_implicit_is_refused_when_switched_off_and_leaks_the_token_when_on(keycloak):
    for client, expect_token in (("flows-web", False), ("flows-legacy", True)):
        url = grants.authorize_url(keycloak.auth_url, client, REDIRECT, "openid", "s", response_type="token",
                                   nonce="n")
        with new_browser() as b:
            frag = fragment_of(browser_login(b, url, "alice").headers["location"])
        if expect_token:
            # the access token is now in the browser's URL bar, history and in reach of every script on the page
            assert claims_of(frag["access_token"])["preferred_username"] == "alice"
        else:
            assert frag["error"] == "unauthorized_client" and "Implicit flow is disabled" in frag["error_description"]


def test_password_grant_is_refused_when_switched_off_and_works_when_on(keycloak):
    status, body = token(keycloak, grants.password("flows-web", "alice", DEMO_PASSWORD))
    assert (status, body["error"]) == (400, "unauthorized_client")
    assert body["error_description"] == "Client not allowed for direct access grants"
    status, body = token(keycloak, grants.password("flows-legacy", "alice", DEMO_PASSWORD))
    assert status == 200  # the app saw alice's password: no MFA, no SSO, no consent screen in between


def test_client_credentials_works_for_the_service_and_not_for_a_public_client(keycloak):
    status, body = token(keycloak, grants.client_credentials(), auth=("flows-service", client_secret("flows-service")))
    assert status == 200 and "refresh_token" not in body  # nothing to refresh: just ask again
    assert claims_of(body["access_token"])["preferred_username"] == "service-account-flows-service"
    status, body = token(keycloak, {**grants.client_credentials(), "client_id": "flows-web"})
    assert (status, body["error"]) == (401, "unauthorized_client")
    status, body = token(keycloak, grants.client_credentials(), auth=("flows-service", "wrong"))
    assert (status, body["error"]) == (401, "unauthorized_client")


def test_the_service_client_cannot_start_a_browser_login(keycloak):
    url = grants.authorize_url(keycloak.auth_url, "flows-service", REDIRECT, "openid", "s")
    r = httpx.get(url)
    assert r.status_code == 400 and "Invalid parameter: redirect_uri" in r.text


def test_device_flow_pending_slow_down_then_tokens(keycloak):
    r = httpx.post(keycloak.device_url, data=grants.device_authorization("flows-tv", "openid"))
    assert r.status_code == 200
    d = r.json()
    assert d["interval"] == 5 and d["expires_in"] == 600 and len(d["user_code"]) == 9  # XXXX-XXXX

    # polling without waiting: the first answer is pending, the second one says slow down
    first = token(keycloak, grants.device_token("flows-tv", d["device_code"]))
    second = token(keycloak, grants.device_token("flows-tv", d["device_code"]))
    assert first[1]["error"] == "authorization_pending" and second[1]["error"] == "slow_down"

    # the user approves on their phone: signs in and presses Yes on "Grant Access to flows-tv"
    with new_browser() as b:
        page = browser_login(b, d["verification_uri_complete"], "alice")
        assert "Grant Access to flows-tv" in page.text
        answer_consent(b, page)

    result = poll_for_token(lambda form: token(keycloak, form), "flows-tv", d["device_code"],
                            interval=d["interval"], expires_in=d["expires_in"])
    assert claims_of(result.tokens["access_token"])["preferred_username"] == "alice"
    assert result.polls[-1]["status"] == 200
    # the device code is single use
    assert token(keycloak, grants.device_token("flows-tv", d["device_code"]))[1]["error"] == "invalid_grant"


def test_device_flow_denied_by_the_user(keycloak):
    d = httpx.post(keycloak.device_url, data=grants.device_authorization("flows-tv", "openid")).json()
    with new_browser() as b:
        answer_consent(b, browser_login(b, d["verification_uri_complete"], "bob"), accept=False)
    time.sleep(1)
    status, body = token(keycloak, grants.device_token("flows-tv", d["device_code"]))
    assert (status, body["error"]) == (400, "access_denied")


def test_device_flow_is_refused_for_a_client_without_it(keycloak):
    r = httpx.post(keycloak.device_url, data=grants.device_authorization("flows-web", "openid"))
    assert r.status_code == 400 and r.json()["error"] == "unauthorized_client"
