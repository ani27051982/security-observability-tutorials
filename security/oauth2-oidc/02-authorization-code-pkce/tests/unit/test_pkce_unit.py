"""Unit tests for lesson 02: PKCE by hand, the client's state and nonce checks, and the attacks.

Author: Animesh Kumar Dubey
"""

import pytest
from fastapi.testclient import TestClient

from oauth_pkce import attacks, pkce
from oauth_pkce.authz_server import Settings, create_app, redirect_allowed
from oauth_pkce.client import ClientConfig, create_client

# RFC 7636 appendix B: these 32 octets give this verifier and this S256 challenge
RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


# --- PKCE ------------------------------------------------------------------------------------------
def test_s256_matches_the_rfc_7636_appendix_b_vector():
    assert pkce.s256(RFC_VERIFIER) == RFC_CHALLENGE
    assert pkce.verify(RFC_VERIFIER, RFC_CHALLENGE, "S256")


def test_new_verifiers_are_43_chars_of_the_unreserved_set_and_never_repeat():
    vs = {pkce.new_verifier() for _ in range(1000)}
    assert len(vs) == 1000 and all(len(v) == 43 and pkce.is_valid_verifier(v) for v in vs)
    assert len(pkce.new_verifier(96)) == 128


@pytest.mark.parametrize("n", [31, 97])
def test_verifier_length_outside_43_to_128_is_refused(n):
    with pytest.raises(ValueError):
        pkce.new_verifier(n)


@pytest.mark.parametrize("verifier, challenge, method", [
    (RFC_VERIFIER, RFC_CHALLENGE, "plain"),         # only S256
    (RFC_VERIFIER, RFC_VERIFIER, "plain"),           # plain: the challenge is the verifier
    ("short", pkce.s256("short"), "S256"),           # too short to be a verifier
    (None, RFC_CHALLENGE, "S256"),
    (RFC_VERIFIER, None, "S256"),
    (pkce.new_verifier(), RFC_CHALLENGE, "S256"),     # someone else's verifier
])
def test_verify_refuses(verifier, challenge, method):
    assert not pkce.verify(verifier, challenge, method)


# --- the attacks ------------------------------------------------------------------------------------
def test_an_intercepted_code_is_useless_with_pkce():
    without = attacks.code_interception(client_uses_pkce=False)
    with_pkce = attacks.code_interception(client_uses_pkce=True)
    assert without["attacker_got_tokens"] is True
    assert with_pkce["attacker_got_tokens"] is False and with_pkce["detail"] == "PKCE verification failed"


@pytest.mark.parametrize("check_state, use_pkce, as_requires, victim_is", [
    (False, False, False, "mallory"),   # no defence: the victim's session is mallory's account
    (True, False, False, None),         # state: the callback is not one we started
    (False, True, False, "mallory"),    # PKCE in the client alone does not help if the AS lets codes skip it
    (False, True, True, None),          # PKCE enforced by the AS: mallory's code needs mallory's verifier
    (True, True, True, None),
])
def test_login_csrf(check_state, use_pkce, as_requires, victim_is):
    r = attacks.login_csrf(check_state, use_pkce, as_requires)
    assert r["victim_logged_in_as"] == victim_is
    assert (r["callback_status"] == 302) == (victim_is is not None)


def test_prefix_matching_sends_the_code_to_the_attacker_and_exact_matching_does_not():
    prefix = {r["redirect_uri"]: r["code_sent_to_host"] for r in attacks.redirect_manipulation("prefix")}
    assert prefix["https://app.example.evil.example/steal"] == "app.example.evil.example"
    assert prefix["https://app.example@evil.example/steal"] == "evil.example"
    exact = attacks.redirect_manipulation("exact")
    assert [r["status"] for r in exact] == [302, 400, 400, 400]
    assert all(r["code_sent_to_host"] is None for r in exact[1:])


def test_the_token_endpoint_refuses_reuse_mismatch_and_downgrade():
    rows = {r["case"]: r for r in attacks.token_endpoint_checks()}
    assert rows["first use with the right verifier"]["status"] == 200
    assert [r["status"] for r in list(rows.values())[1:]] == [400] * 6
    assert "PKCE downgrade" in rows["a verifier for a code issued without a challenge"]["result"]


def test_an_id_token_from_another_login_is_refused_by_the_nonce_check():
    assert attacks.id_token_replay(check_nonce=True)["logged_in_as"] is None
    assert attacks.id_token_replay(check_nonce=False)["logged_in_as"] == "mallory"


# --- the client and the server, piece by piece ------------------------------------------------------------
def world(**client_kw):
    as_app = create_app(Settings())
    client, wire = attacks._client(as_app, **client_kw)
    return as_app, client, TestClient(as_app, base_url=attacks.AS)


def test_a_full_login_starts_a_session_and_burns_the_transaction():
    as_app, client, as_browser = world()
    cb = attacks.browser_login(client, as_browser, "alice")
    assert cb.status_code == 302 and cb.headers["location"] == "/me"
    assert client.get("/me").json() == {"sub": "alice", "name": "alice"}
    assert client.app.state.pending == {}  # state, nonce and verifier are gone after one use
    assert client.get("/healthz").json() == as_browser.get("/healthz").json() == {"status": "ok"}


def test_login_redirect_carries_state_nonce_and_s256_challenge():
    _, client, _ = world()
    q = attacks._query(client.get("/login", follow_redirects=False).headers["location"])
    assert q["code_challenge_method"] == "S256" and len(q["code_challenge"]) == 43
    assert len(q["state"]) >= 22 and len(q["nonce"]) >= 22
    assert set(client.cookies) == {"oauth_tx"}


def test_callback_reports_errors_from_the_authorization_server():
    _, client, _ = world()
    r = client.get("/callback", params={"error": "access_denied", "error_description": "user said no"})
    assert r.status_code == 400 and r.json()["error"] == "access_denied"


def test_an_expired_transaction_is_refused():
    now = [1000.0]
    as_app = create_app(Settings())
    cfg = ClientConfig(attacks.AS, attacks.AS + "/authorize", attacks.AS + "/token", attacks.AS + "/jwks", "web",
                       attacks.CALLBACK)
    client = TestClient(create_client(cfg, transport=attacks._Wire(as_app), clock=lambda: now[0]),
                        base_url="http://127.0.0.1")
    to_as = attacks._query(client.get("/login", follow_redirects=False).headers["location"])
    back = attacks._authorize(TestClient(as_app, base_url=attacks.AS), "alice",
                              **{k: v for k, v in to_as.items() if k != "response_type"})
    now[0] += 601
    r = client.get("/callback", params=attacks._query(back.headers["location"]))
    assert r.status_code == 400 and "state mismatch" in r.json()["error"]


def test_logins_nobody_finished_are_dropped_after_600_s():
    clock = [1_000_000.0]
    as_app = create_app(Settings())
    cfg = ClientConfig(attacks.AS, attacks.AS + "/authorize", attacks.AS + "/token", attacks.AS + "/jwks", "web",
                       attacks.CALLBACK)
    client = TestClient(create_client(cfg, transport=attacks._Wire(as_app), clock=lambda: clock[0]),
                        base_url="http://127.0.0.1")
    for _ in range(3):
        client.get("/login", follow_redirects=False)  # the user closed the tab at the login page
    clock[0] += 601
    client.get("/login", follow_redirects=False)
    assert len(client.app.state.pending) == 1


def test_a_state_that_is_not_ascii_is_a_mismatch_not_an_error():
    _, client, _ = world()
    client.get("/login", follow_redirects=False)
    r = TestClient(client.app, base_url=str(client.base_url), cookies=dict(client.cookies),
                   raise_server_exceptions=False).get("/callback", params={"state": "\u00e9", "code": "c"})
    assert r.status_code == 400 and "state mismatch" in r.json()["error"]


def test_an_expired_code_and_wrong_grant_type_are_refused():
    now = [0.0]
    as_app = create_app(Settings(), clock=lambda: now[0])
    tc = TestClient(as_app, base_url=attacks.AS)
    v = pkce.new_verifier()
    loc = attacks._authorize(tc, "alice", client_id="web", redirect_uri=attacks.CALLBACK, scope="openid",
                             code_challenge=pkce.s256(v), code_challenge_method="S256").headers["location"]
    now[0] = 61
    r = tc.post("/token", data={"grant_type": "authorization_code", "code": attacks._query(loc)["code"],
                                "redirect_uri": attacks.CALLBACK, "client_id": "web", "code_verifier": v})
    assert r.json()["error_description"] == "code expired"
    assert tc.post("/token", data={"grant_type": "password"}).json()["error"] == "unsupported_grant_type"


def test_the_server_refuses_missing_pkce_and_bad_response_types_by_redirect():
    tc = TestClient(create_app(Settings(require_pkce=True)), base_url=attacks.AS)
    no_pkce = attacks._authorize(tc, "alice", client_id="web", redirect_uri=attacks.CALLBACK, state="s")
    assert attacks._query(no_pkce.headers["location"]) == {"error": "invalid_request", "state": "s"}
    token = tc.get("/authorize", params={"response_type": "token", "client_id": "web",
                                          "redirect_uri": attacks.CALLBACK}, follow_redirects=False)
    assert attacks._query(token.headers["location"])["error"] == "unsupported_response_type"
    unknown = attacks._authorize(tc, "alice", client_id="nobody", redirect_uri=attacks.CALLBACK)
    assert unknown.status_code == 400 and "location" not in unknown.headers


def test_userinfo_needs_a_token_the_server_issued():
    as_app, client, as_browser = world()
    attacks.browser_login(client, as_browser, "bob")
    assert as_browser.get("/userinfo", headers={"authorization": "Bearer nope"}).status_code == 401
    token = next(iter(as_app.state.tokens))
    assert as_browser.get("/userinfo", headers={"authorization": f"Bearer {token}"}).json() == {"sub": "bob"}


@pytest.mark.parametrize("kid, garbage, expect", [
    ("mini-1", False, "ID token rejected: Signature verification failed"),  # right kid, attacker's key
    ("other", False, "ID token signed with an unknown key"),
    (None, True, "ID token rejected"),
])
def test_id_tokens_the_server_did_not_sign_are_refused(kid, garbage, expect):
    from oauth_testkit import RsaKey

    as_app = create_app(Settings())
    victim, wire = attacks._client(as_app)
    claims = {"iss": attacks.AS, "aud": "web", "sub": "mallory", "iat": 1, "exp": 2**31}
    wire.replace_id_token = "x.y.z" if garbage else RsaKey(kid=kid).sign(claims)
    r = attacks.browser_login(victim, TestClient(as_app, base_url=attacks.AS), "alice")
    assert r.status_code == 400 and r.json()["error"].startswith(expect)


def test_a_failed_token_request_is_reported():
    as_app, client, as_browser = world()
    to_as = attacks._query(client.get("/login", follow_redirects=False).headers["location"])
    back = attacks._query(attacks._authorize(as_browser, "alice", **{k: v for k, v in to_as.items()
                                                                       if k != "response_type"}).headers["location"])
    as_app.state.codes.clear()  # the code expired or was used
    r = client.get("/callback", params=back)
    assert r.status_code == 400 and r.json()["detail"]["error"] == "invalid_grant"


def test_redirect_allowed_exact_versus_prefix():
    assert redirect_allowed(["https://a/cb"], "https://a/cb", "exact")
    assert not redirect_allowed(["https://a/cb"], "https://a/cb/", "exact")
    assert redirect_allowed(["https://a/cb"], "https://a/cb/../x", "prefix")


def test_config_from_env_points_at_keycloak_and_the_serve_module_imports(monkeypatch):
    cfg = ClientConfig.from_env({"KEYCLOAK_URL": "http://kc:8080/", "CLIENT_ID": "x"})
    assert cfg.token_url == "http://kc:8080/realms/oauth2-oidc/protocol/openid-connect/token"
    assert cfg.client_id == "x" and cfg.redirect_uri == "http://127.0.0.1:8402/callback"
    from oauth_pkce import serve

    assert serve.app.title.startswith("authorization code")
