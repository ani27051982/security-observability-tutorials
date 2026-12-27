"""Unit tests for lesson 03: the OIDC login against a fake provider, and each ID token check failing alone.

Author: Animesh Kumar Dubey
"""

import hashlib
import hmac
import json
import time
import urllib.parse

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient

from oauth_testkit import FakeOP, RsaKey, b64url
from oidc_login.app import config_from_env, create_app
from oidc_login.rp import IdTokenError, RelyingParty, RpConfig, at_hash

ISSUER = "http://op.test/realms/test"


def make(op: FakeOP | None = None, **app_kw):
    op = op or FakeOP(ISSUER)
    cfg = RpConfig(ISSUER, "oidc-web", "test-secret", "http://127.0.0.1/callback", "http://127.0.0.1/logged-out")
    browser = TestClient(create_app(cfg, transport=op.transport(), **app_kw), base_url="http://127.0.0.1")
    return op, browser


def login(op: FakeOP, browser: TestClient) -> httpx.Response:
    to_op = browser.get("/login", follow_redirects=False).headers["location"]
    # the browser goes to the provider; the fake signs op.user in and redirects back
    back = TestClient(op.app, base_url="http://op.test").get(to_op, follow_redirects=False)
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(back.headers["location"]).query))
    return browser.get("/callback", params=q, follow_redirects=False)


def test_login_validates_everything_and_me_returns_claims_not_tokens():
    op, browser = make()
    r = login(op, browser)
    assert r.status_code == 302 and r.headers["location"] == "/me"
    me = browser.get("/me").json()
    assert me["sub"] == "alice-id" and me["username"] == "alice" and me["email"] == "alice@example.test"
    assert "eyJ" not in browser.get("/me").text  # no JWT reaches the browser
    sent = op.token_requests[0]
    assert sent["grant_type"] == "authorization_code" and len(sent["code_verifier"]) >= 43
    assert "client_secret" not in sent  # client_secret_basic: the secret travels in the header


def test_authorization_request_has_pkce_state_nonce_and_scope():
    op, browser = make()
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(
        browser.get("/login", follow_redirects=False).headers["location"]).query))
    assert q["code_challenge_method"] == "S256" and q["scope"] == "openid profile email"
    assert {"state", "nonce", "code_challenge", "redirect_uri"} <= set(q)


@pytest.mark.parametrize("override, error", [
    ({"iss": "http://evil.test/realms/test"}, "iss"),
    ({"aud": "another-client"}, "aud"),
    ({"aud": ["another-client", "oidc-web"], "azp": "another-client"}, "azp"),
    ({"exp": int(time.time()) - 120}, "expired"),
    ({"iat": int(time.time()) + 3600}, "issued in the future"),
    ({"nonce": "nonce-of-another-login"}, "nonce"),
    ({"nonce": None}, "nonce"),
    ({"at_hash": "AAAAAAAAAAAAAAAAAAAAAA"}, "at_hash"),
    ({"sub": ""}, "no sub"),
])
def test_each_id_token_check_refuses_on_its_own(override, error):
    op, browser = make()
    op.id_token_overrides = override
    r = login(op, browser)
    assert r.status_code == 401 and error in r.json()["error"]
    assert browser.get("/me").status_code == 401


def test_a_list_audience_with_our_client_and_no_azp_is_fine():
    op, browser = make()
    op.id_token_overrides = {"aud": ["oidc-web", "orders-api"], "azp": None}
    assert login(op, browser).status_code == 302


def test_an_id_token_signed_with_another_key_is_refused():
    op, browser = make()
    op.signing_key = RsaKey(kid="op-1")  # same kid, attacker's key
    assert "signature: bad_signature" in login(op, browser).json()["error"]


def test_userinfo_for_another_subject_is_refused():
    op, browser = make()
    op.userinfo_overrides = {"sub": "mallory-id"}
    assert "userinfo sub differs" in login(op, browser).json()["error"]


def test_discovery_for_another_issuer_is_refused():
    op, browser = make()
    op.discovery_overrides = {"issuer": "http://evil.test"}
    with pytest.raises(IdTokenError, match="discovery issuer"):
        browser.get("/login")


def test_callback_without_our_state_or_with_an_error_is_refused():
    op, browser = make()
    assert browser.get("/callback", params={"code": "c", "state": "s"}).json() == {"error": "state mismatch"}
    to_op = browser.get("/login", follow_redirects=False).headers["location"]
    state = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(to_op).query))["state"]
    r = browser.get("/callback", params={"error": "access_denied", "state": state})
    assert r.json() == {"error": "access_denied"}


def test_a_login_must_finish_within_600_s():
    now = [time.time()]
    op, browser = make(clock=lambda: now[0])
    for _ in range(3):
        browser.get("/login", follow_redirects=False)  # the user closed the tab at the login page
    to_op = browser.get("/login", follow_redirects=False).headers["location"]
    now[0] += 600
    state = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(to_op).query))["state"]
    assert browser.get("/callback", params={"code": "c", "state": state}).json() == {"error": "state mismatch"}
    assert browser.app.state.pending == {}


def test_a_token_endpoint_error_is_reported():
    op, browser = make()
    op.token_error = "invalid_grant"
    r = login(op, browser)
    assert r.status_code == 400 and "token request failed" in r.json()["error"]


def test_logout_drops_the_session_and_sends_id_token_hint():
    op, browser = make()
    login(op, browser)
    r = browser.get("/logout", follow_redirects=False)
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(r.headers["location"]).query))
    assert r.headers["location"].startswith(ISSUER + "/protocol/openid-connect/logout?")
    assert q["post_logout_redirect_uri"] == "http://127.0.0.1/logged-out" and q["id_token_hint"].count(".") == 2
    assert browser.get("/me").status_code == 401
    assert browser.get("/logout", follow_redirects=False).headers["location"] == "/logged-out"
    assert browser.get("/logged-out").json() == {"status": "logged out"}
    assert browser.get("/healthz").json() == {"status": "ok"}


# --- the relying party on its own -----------------------------------------------------------------
def rp_for(op):
    return RelyingParty(RpConfig(ISSUER, "oidc-web", "test-secret", "http://127.0.0.1/cb", "http://127.0.0.1/"),
                        op.transport())


def run(coro):
    import asyncio
    return asyncio.run(coro)


def test_rotated_keys_are_fetched_once_for_a_new_kid():
    op = FakeOP(ISSUER)
    rp = rp_for(op)
    good = op.key.sign({"iss": ISSUER, "aud": "oidc-web", "sub": "s", "nonce": "n", "iat": int(time.time()),
                        "exp": int(time.time()) + 60})
    run(rp.validate_id_token(good, "n"))
    op.key = RsaKey(kid="op-2")  # the provider rotates
    rotated = op.key.sign({"iss": ISSUER, "aud": "oidc-web", "sub": "s", "nonce": "n", "iat": int(time.time()),
                           "exp": int(time.time()) + 60})
    assert run(rp.validate_id_token(rotated, "n"))["sub"] == "s"
    assert rp.jwks_fetches == 2


@pytest.mark.parametrize("token, error", [
    ("not-a-jwt", "not a JWT"),
    ("eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.", "alg 'none' is not allowed"),
])
def test_garbage_and_alg_none_are_refused(token, error):
    with pytest.raises(IdTokenError, match=error):
        run(rp_for(FakeOP(ISSUER)).validate_id_token(token, "n"))


def test_hs256_signed_with_the_public_key_is_refused():
    # by hand: PyJWT refuses to use a public key as an HMAC secret, an attacker does not
    op = FakeOP(ISSUER)
    pem = op.key.private.public_key().public_bytes(serialization.Encoding.PEM,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo)
    now = int(time.time())
    body = {"iss": ISSUER, "aud": "oidc-web", "sub": "admin-id", "nonce": "n", "iat": now, "exp": now + 60}
    signing_input = ".".join(b64url(json.dumps(part).encode()) for part in ({"alg": "HS256", "kid": "op-1"}, body))
    token = signing_input + "." + b64url(hmac.new(pem, signing_input.encode(), hashlib.sha256).digest())
    with pytest.raises(IdTokenError, match="alg 'HS256'"):
        run(rp_for(op).validate_id_token(token, "n"))


def test_userinfo_errors_are_reported():
    op = FakeOP(ISSUER)

    async def failing(request):
        return httpx.Response(401) if "userinfo" in request.url.path else await op.transport().handle_async_request(request)

    rp = RelyingParty(rp_for(op).cfg, httpx.MockTransport(failing))
    with pytest.raises(IdTokenError, match="userinfo answered 401"):
        run(rp.userinfo("at", "alice-id"))


def test_at_hash_is_the_left_half_of_sha256():
    # OIDC Core 3.1.3.6; the value Keycloak computed for one of its tokens is checked in integration
    assert len(at_hash("token")) == 22 and at_hash("token") != at_hash("token2")


def test_config_from_env_defaults_to_the_lesson_realm():
    cfg = config_from_env({})
    assert cfg.issuer.endswith("/realms/oauth2-oidc") and cfg.client_id == "oidc-web"
