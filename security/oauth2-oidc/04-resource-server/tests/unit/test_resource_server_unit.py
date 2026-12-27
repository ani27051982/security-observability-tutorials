"""Unit tests for lesson 04: tokens signed in the test, a JWKS served in-process, every rejection.

Author: Animesh Kumar Dubey
"""

import base64
import json
import re
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient

from oauth_testkit import FakeIdP, RsaKey
from oauth_resource_server.api import create_app, settings_from_env
from oauth_resource_server.validator import Settings, TokenValidator, scopes_of

AUD = "orders-api"


@pytest.fixture
def idp():
    with FakeIdP() as idp:
        idp.key = RsaKey(kid="k1")
        idp.serve_jwks(idp.key)
        yield idp


@pytest.fixture
def api(idp):
    s = Settings(issuer=idp.url, audience=AUD, jwks_url=idp.url + "/jwks", refetch_cooldown_s=1)
    return TestClient(create_app(TokenValidator(s)))


def claims(idp, **over):
    now = int(time.time())
    c = {"iss": idp.url, "aud": AUD, "sub": "svc-1", "azp": "orders-reader", "iat": now, "exp": now + 300,
         "scope": "orders.read", "typ": "Bearer"}
    for k, v in over.items():
        if v is None:
            c.pop(k)
        else:
            c[k] = v
    return c


def call(api, token, method="GET"):
    if method == "POST":
        return api.post("/orders", json={"item": "mouse"}, headers={"Authorization": f"Bearer {token}"})
    return api.get("/orders", headers={"Authorization": f"Bearer {token}"})


def test_a_good_token_reads_orders(api, idp):
    r = call(api, idp.key.sign(claims(idp)))
    assert r.status_code == 200 and r.json()["caller"] == "orders-reader"


def test_write_needs_the_write_scope_and_says_so(api, idp):
    r = call(api, idp.key.sign(claims(idp)), "POST")
    assert r.status_code == 403
    assert r.headers["www-authenticate"] == ('Bearer realm="orders", error="insufficient_scope", '
                                             'error_description="needs scope orders.write", scope="orders.write"')
    r = call(api, idp.key.sign(claims(idp, scope="orders.read orders.write")), "POST")
    assert r.status_code == 201 and r.json()["owner"] == "svc-1"


def test_no_token_gets_a_challenge_without_an_error_code(api):
    r = api.get("/orders")
    assert r.status_code == 401 and r.headers["www-authenticate"] == 'Bearer realm="orders"'
    assert api.get("/orders", headers={"Authorization": "Basic YTpi"}).status_code == 401
    assert api.get("/orders?access_token=x").status_code == 401  # query strings are not read


@pytest.mark.parametrize("over, detail", [
    ({"iss": "http://evil.test"}, "token from another issuer"),
    ({"aud": "inventory-api"}, "token is for another audience"),
    ({"aud": None}, 'invalid token: Token is missing the "aud" claim'),
    (lambda now: {"exp": now - 31}, "token expired"),
    (lambda now: {"nbf": now + 60}, "token not valid yet"),
    ({"sub": None}, 'invalid token: Token is missing the "sub" claim'),
    ({"typ": "ID"}, "not an access token"),
])
def test_claims_that_make_a_signed_token_unacceptable(api, idp, over, detail):
    # times are taken now, not when pytest collects the file: the whole section runs for longer than 30 s before this
    over = over(int(time.time())) if callable(over) else over
    r = call(api, idp.key.sign(claims(idp, **over)))
    assert r.status_code == 401 and r.json()["detail"] == detail
    assert 'error="invalid_token"' in r.headers["www-authenticate"]


def test_clock_skew_within_the_leeway_is_accepted(api, idp):
    assert call(api, idp.key.sign(claims(idp, exp=int(time.time()) - 20))).status_code == 200


def test_audience_lists_are_fine_when_they_contain_us(api, idp):
    assert call(api, idp.key.sign(claims(idp, aud=["account", AUD]))).status_code == 200


def b64(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def test_alg_none_is_refused(api, idp):
    token = b64({"alg": "none", "kid": "k1"}) + "." + b64(claims(idp)) + "."
    assert call(api, token).json()["detail"] == "algorithm none not accepted"


def test_hs256_signed_with_the_public_key_is_refused(api, idp):
    # the classic confusion: the attacker signs with HMAC, using the public key (which anyone has) as secret
    pem = idp.key.private.public_key().public_bytes(serialization.Encoding.PEM,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo)
    import hmac, hashlib
    head = b64({"alg": "HS256", "kid": "k1", "typ": "JWT"}) + "." + b64(claims(idp, scope="orders.write"))
    sig = base64.urlsafe_b64encode(hmac.new(pem, head.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    assert call(api, head + "." + sig).json()["detail"] == "algorithm HS256 not accepted"


def test_a_forged_signature_and_garbage_are_refused(api, idp):
    forged = RsaKey(kid="k1").sign(claims(idp))  # right kid, wrong key
    assert call(api, forged).json()["detail"] == "invalid token: Signature verification failed"
    api = TestClient(api.app, raise_server_exceptions=False)
    odd_kid = b64({"alg": "RS256", "kid": 5}) + "." + b64(claims(idp)) + ".eHg"
    for garbage in ("not.a.jwt", "x", odd_kid):
        assert call(api, garbage).json()["detail"] == "malformed token"


def test_key_rotation_is_picked_up_and_unknown_kids_do_not_hammer_the_idp(api, idp):
    assert call(api, idp.key.sign(claims(idp))).status_code == 200
    assert idp.hits["/jwks"] == 1
    for _ in range(5):  # cached: no new fetch
        call(api, idp.key.sign(claims(idp)))
    assert idp.hits["/jwks"] == 1
    new = RsaKey(kid="k2")
    idp.serve_jwks(idp.key, new)  # the issuer publishes the next key...
    # ...and signs with it at once: inside the cooldown after our last fetch, the new kid is refused
    assert call(api, new.sign(claims(idp))).json()["detail"] == "unknown signing key"
    assert idp.hits["/jwks"] == 1
    time.sleep(1.1)  # cooldown (1 s in this test, 30 s by default) over: one refetch finds k2
    assert call(api, new.sign(claims(idp))).status_code == 200
    assert idp.hits["/jwks"] == 2
    attacker = RsaKey(kid="x")
    for i in range(50):  # an attacker sends tokens with made-up kids
        assert call(api, attacker.sign(claims(idp), headers={"kid": f"x{i}"})).json()["detail"] == "unknown signing key"
    assert idp.hits["/jwks"] == 2  # all inside the cooldown that the k2 refetch started


def test_an_unreachable_jwks_is_a_401_not_a_500(idp):
    s = Settings(issuer=idp.url, audience=AUD, jwks_url="http://127.0.0.1:9/jwks")
    api = TestClient(create_app(TokenValidator(s)))
    assert call(api, idp.key.sign(claims(idp))).json()["detail"] == "cannot reach the issuer's JWKS"


def test_an_empty_jwks_is_a_401_not_a_500(api, idp):
    idp.serve_jwks()
    api = TestClient(api.app, raise_server_exceptions=False)
    assert call(api, idp.key.sign(claims(idp))).status_code == 401


@pytest.mark.parametrize("answer", [
    lambda *_: (503, {"error": "try later"}),
    lambda *_: (200, b"<html>maintenance</html>"),
    lambda *_: (200, {"keys": []}),
])
def test_cached_keys_serve_through_an_outage_and_the_idp_is_not_hammered(idp, answer):
    v = TokenValidator(Settings(issuer=idp.url, audience=AUD, jwks_url=idp.url + "/jwks"))
    api = TestClient(create_app(v), raise_server_exceptions=False)
    token = idp.key.sign(claims(idp))
    assert call(api, token).status_code == 200
    assert 3890 < v.jwks.good_until - time.monotonic() <= 3900  # 5 minutes in the cache and one hour more
    idp.routes["/jwks"] = answer
    for _ in range(20):
        v.jwks.jwk_set_cache.put(None)  # the cache has expired
        assert call(api, token).status_code == 200
    assert call(api, RsaKey(kid="new").sign(claims(idp))).json()["detail"] == "unknown signing key"
    assert idp.hits["/jwks"] == 2  # one failed try, then none for 30 s
    v.jwks.good_until = time.monotonic()  # but not for ever: a key the issuer revoked must stop working too
    v.jwks.jwk_set_cache.put(None)
    assert call(api, token).json()["detail"] == "cannot reach the issuer's JWKS"


@pytest.mark.parametrize("alg", ['x"y', "a\\b", "a\r\nSet-Cookie: x=1", "\u4f60"])
def test_the_challenge_header_stays_well_formed_whatever_the_token_says(api, idp, alg):
    api = TestClient(api.app, raise_server_exceptions=False)
    r = call(api, b64({"alg": alg, "kid": "k1"}) + "." + b64(claims(idp)) + ".x")
    assert r.status_code == 401 and "set-cookie" not in r.headers
    # RFC 6750, section 3: error_description is %x20-21 / %x23-5B / %x5D-7E, so no quote and no backslash inside
    assert re.fullmatch(r'Bearer realm="orders", error="invalid_token", error_description="[\x20-\x21\x23-\x5b\x5d-\x7e]*"',
                        r.headers["www-authenticate"])
    missing = call(api, idp.key.sign(claims(idp, aud=None)))
    assert missing.headers["www-authenticate"].endswith("error_description=\"invalid token: Token is missing the 'aud' claim\"")


def test_scopes_of_reads_scope_and_scp():
    assert scopes_of({"scope": "a b"}) == {"a", "b"}
    assert scopes_of({"scp": ["a", "c"]}) == {"a", "c"}
    assert scopes_of({}) == set()


def test_settings_from_env_and_health():
    s = settings_from_env({"RS_ISSUER": "http://kc/realms/r"})
    assert s.jwks_url == "http://kc/realms/r/protocol/openid-connect/certs" and s.audience == AUD
    from oauth_resource_server import api as module
    assert TestClient(module.app).get("/healthz").json() == {"status": "ok"}
    assert jwt.__version__.startswith("2.")
