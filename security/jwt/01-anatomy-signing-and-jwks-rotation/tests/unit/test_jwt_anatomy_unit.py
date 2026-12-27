"""Unit tests: token anatomy, the four algorithms, key rotation and the caching verifier.

Author: Animesh Kumar Dubey
"""

import json
import threading

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient

from jwt_anatomy import algorithms, anatomy
from jwt_anatomy.api import create_app
from jwt_anatomy.keyring import KeyRing, RotationTooEarly
from jwt_anatomy.verifier import JwksVerifier, KeysUnavailable, UnknownKey


class Clock:
    def __init__(self, t: float = 1_700_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


# ---------------------------------------------------------------- anatomy
def test_three_segments_and_the_signature_covers_the_ascii_signing_input():
    secret = b"k" * 32
    token = jwt.encode({"sub": "u1"}, secret, algorithm="HS256")
    parts = anatomy.split(token)
    assert parts.header == {"alg": "HS256", "typ": "JWT"}
    assert parts.payload == {"sub": "u1"}
    assert len(parts.signature) == 32  # SHA-256 output
    assert parts.signing_input == token.rsplit(".", 1)[0].encode()


def test_hs256_by_hand_matches_pyjwt_byte_for_byte():
    secret = b"s" * 32
    header, payload = {"alg": "HS256", "typ": "JWT"}, {"sub": "u1", "n": 1}
    assert anatomy.hs256_by_hand(header, payload, secret) == jwt.encode(payload, secret, algorithm="HS256")


def test_the_payload_is_encoded_not_encrypted():
    token = jwt.encode({"email": "alice@example.test"}, b"x" * 32, algorithm="HS256")
    assert b"alice@example.test" in anatomy.b64url_decode(token.split(".")[1])


def test_reserialising_the_same_claims_breaks_the_signature():
    pair = algorithms.new_keypair("ES256")
    token = algorithms.sign(pair, {"sub": "u1", "admin": False}, "k1")
    head, body, sig = token.split(".")
    spaced = anatomy.b64url_encode(json.dumps(json.loads(anatomy.b64url_decode(body)), indent=1).encode())
    with pytest.raises(jwt.InvalidSignatureError):
        algorithms.verify(pair, f"{head}.{spaced}.{sig}")


def test_split_rejects_a_jwe_or_garbage():
    with pytest.raises(ValueError, match="3 segments"):
        anatomy.split("a.b.c.d.e")


# ---------------------------------------------------------------- algorithms
@pytest.mark.parametrize("alg", algorithms.ALGORITHMS)
def test_every_algorithm_round_trips_and_detects_tampering(alg):
    pair = algorithms.new_keypair(alg)
    token = algorithms.sign(pair, {"sub": "u1", "role": "user"}, "k1")
    assert algorithms.verify(pair, token)["role"] == "user"
    head, _, sig = token.split(".")
    forged = anatomy.b64url_encode(anatomy.compact_json({"sub": "u1", "role": "admin"}))
    with pytest.raises(jwt.InvalidSignatureError):
        algorithms.verify(pair, f"{head}.{forged}.{sig}")


@pytest.mark.parametrize("alg", ["RS256", "ES256", "EdDSA"])
def test_public_keys_verify_but_cannot_sign(alg):
    pair = algorithms.new_keypair(alg)
    jwk = algorithms.public_jwk(pair, "k1")
    assert not {"d", "p", "q"} & set(jwk), "private parts must never be in a JWK we publish"
    assert jwk["kid"] == "k1" and jwk["use"] == "sig" and jwk["alg"] == alg
    pub = jwt.PyJWK(jwk)
    token = algorithms.sign(pair, {"sub": "u"}, "k1")
    assert jwt.decode(token, pub.key, algorithms=[alg])["sub"] == "u"


def test_an_hs256_secret_is_never_published():
    with pytest.raises(ValueError, match="never be published"):
        algorithms.public_jwk(algorithms.new_keypair("HS256"), "k1")


def test_unknown_algorithm_is_refused():
    with pytest.raises(ValueError):
        algorithms.new_keypair("HS1")


def test_signature_sizes_order_hs256_eddsa_es256_rs256():
    table = algorithms.size_table()
    assert table["HS256"]["signature_chars"] == 43      # 32 bytes
    assert table["ES256"]["signature_chars"] == 86      # 64 bytes: r || s, not DER
    assert table["EdDSA"]["signature_chars"] == 86      # 64 bytes
    assert table["RS256"]["signature_chars"] == 342     # 256 bytes for a 2048-bit modulus
    assert table["RS256"]["token_chars"] - table["ES256"]["token_chars"] == 256


def test_benchmark_reports_every_algorithm():
    result = algorithms.benchmark(iterations=3)
    assert set(result) == set(algorithms.ALGORITHMS)
    assert all(v["sign_us"] > 0 and v["verify_us"] > 0 for v in result.values())


# ---------------------------------------------------------------- key ring
def test_ring_refuses_hs256():
    with pytest.raises(ValueError, match="asymmetric"):
        KeyRing(alg="HS256")


def test_new_ring_publishes_the_next_key_before_it_signs():
    ring = KeyRing(clock=Clock())
    states = ring.states()
    assert len(states["active"]) == 1 and len(states["next"]) == 1 and states["retiring"] == []
    assert {k["kid"] for k in ring.jwks()["keys"]} == {*states["active"], *states["next"]}


def test_rotation_too_early_is_refused_then_allowed_after_the_cache_ttl():
    clock = Clock()
    ring = KeyRing(clock=clock, jwks_cache_ttl=300)
    clock.t += 299
    with pytest.raises(RotationTooEarly):
        ring.rotate()
    clock.t += 1
    nxt = ring.states()["next"][0]
    assert ring.rotate().kid == nxt


def test_overlap_window_is_token_ttl_plus_skew_plus_cache_ttl():
    assert KeyRing(clock=Clock(), token_ttl=300, max_skew=60, jwks_cache_ttl=300).overlap == 660


def test_old_tokens_verify_during_the_overlap_and_fail_after_purge():
    clock = Clock()
    ring = KeyRing(clock=clock)
    verifier = JwksVerifier(ring.jwks, ring.issuer, ring.audience, clock=clock, cache_ttl=0)
    old = ring.sign("alice")
    clock.t += 300
    ring.rotate()
    new = ring.sign("alice")
    assert jwt.get_unverified_header(old)["kid"] != jwt.get_unverified_header(new)["kid"]
    assert verifier.verify(old)["sub"] == verifier.verify(new)["sub"] == "alice"
    clock.t += 200
    assert ring.purge() == []  # the overlap (660 s) has not passed: nothing removed
    clock.t += 460
    assert len(ring.purge()) == 1
    with pytest.raises(UnknownKey):
        verifier.verify(old)


def test_force_purge_and_compromise_remove_keys_now():
    clock = Clock()
    ring = KeyRing(clock=clock)
    clock.t += 300
    ring.rotate()
    assert len(ring.purge(force=True)) == 1
    active = ring.active.kid
    ring.compromise(active)
    assert ring.active.kid != active and active not in str(ring.jwks())


def test_after_a_compromise_the_published_next_key_signs():
    clock = Clock()
    ring = KeyRing(clock=clock)
    verifier = JwksVerifier(ring.jwks, ring.issuer, ring.audience, clock=clock)
    leaked, nxt = ring.sign("mallory"), ring.states()["next"][0]
    verifier.verify(ring.sign("bob"))  # caches the JWKS
    ring.compromise(ring.active.kid)
    assert ring.active.kid == nxt and len(ring.states()["next"]) == 1
    assert verifier.verify(ring.sign("bob"))["sub"] == "bob"  # every cached JWKS has this key already
    assert verifier.verify(leaked)["sub"] == "mallory"  # and still has the leaked one, until the cache expires
    clock.t += 299
    ring.compromise(ring.states()["next"][0])  # the key in waiting can leak too
    clock.t += 1
    with pytest.raises(UnknownKey):
        verifier.verify(leaked)
    clock.t += 299
    assert ring.rotate().state == "active"
    single = KeyRing(clock=clock, prepublish=False)
    single.compromise(single.active.kid)
    assert len(single.jwks()["keys"]) == 1  # nothing in waiting: a new key, which cached verifiers do not know


def test_without_prepublication_a_cached_verifier_rejects_fresh_tokens():
    clock = Clock()
    ring = KeyRing(clock=clock, prepublish=False)
    verifier = JwksVerifier(ring.jwks, ring.issuer, ring.audience, clock=clock, cache_ttl=300,
                            min_refetch_interval=10_000)
    verifier.verify(ring.sign("bob"))  # caches the JWKS with only the first key
    ring.rotate()
    with pytest.raises(UnknownKey):
        verifier.verify(ring.sign("bob"))
    clock.t += 300  # cache expires: the new key is fetched and the token verifies
    assert verifier.verify(ring.sign("bob"))["sub"] == "bob"


def test_with_prepublication_the_cached_jwks_already_has_the_new_key():
    clock = Clock()
    ring = KeyRing(clock=clock, jwks_cache_ttl=300)
    verifier = JwksVerifier(ring.jwks, ring.issuer, ring.audience, clock=clock, cache_ttl=300,
                            min_refetch_interval=10_000)
    clock.t += 10
    verifier.verify(ring.sign("bob"))  # cached at t+10 with active AND next
    clock.t += 290
    ring.rotate()  # t+300: allowed, the next key has been public for 300 s
    assert verifier.verify(ring.sign("bob"))["sub"] == "bob"
    assert verifier.fetches == 1  # no miss, no refetch


def test_expiry_and_not_before_use_the_injected_clock_with_leeway():
    clock = Clock()
    ring = KeyRing(clock=clock, token_ttl=300)
    verifier = JwksVerifier(ring.jwks, ring.issuer, ring.audience, clock=clock, leeway=30)
    token = ring.sign("u", {"nbf": int(clock.t) + 60})
    clock.t += 29
    with pytest.raises(jwt.ImmatureSignatureError):
        verifier.verify(token)
    clock.t += 300  # 329 s after iat: past exp (300) but inside the 30 s leeway
    assert verifier.verify(token)["sub"] == "u"
    clock.t += 1
    with pytest.raises(jwt.ExpiredSignatureError):
        verifier.verify(token)


# ---------------------------------------------------------------- verifier
def test_unknown_kid_refetches_once_then_is_rate_limited():
    clock = Clock()
    ring = KeyRing(clock=clock)
    verifier = JwksVerifier(ring.jwks, ring.issuer, ring.audience, clock=clock, cache_ttl=300,
                            min_refetch_interval=30)
    verifier.verify(ring.sign("u"))
    forged = jwt.encode({"sub": "u"}, "x" * 32, algorithm="HS256", headers={"kid": "random-1"})
    clock.t += 31
    for _ in range(1000):  # a kid flood
        with pytest.raises(UnknownKey):
            verifier.verify(forged)
    assert verifier.fetches == 2  # first load + one refetch, not 1001


def test_an_unreachable_issuer_is_asked_every_30_s_not_on_every_request():
    clock = Clock()
    ring = KeyRing(clock=clock)
    calls = []

    def fetch():
        calls.append(clock.t)
        if down:
            raise httpx.ConnectError("issuer is down")
        return ring.jwks()

    down, token = True, ring.sign("u")
    verifier = JwksVerifier(fetch, ring.issuer, ring.audience, clock=clock)
    for _ in range(100):
        with pytest.raises(KeysUnavailable):
            verifier.verify(token)
    assert len(calls) == 1
    down = False
    clock.t += 30
    assert verifier.verify(token)["sub"] == "u"
    down = True
    clock.t += 31
    forged = jwt.encode({"sub": "u"}, "x" * 32, algorithm="HS256", headers={"kid": "random-1"})
    for _ in range(100):
        with pytest.raises(UnknownKey):
            verifier.verify(forged)
        assert verifier.verify(token)["sub"] == "u"  # the keys in the cache keep working until it expires
    assert len(calls) == 3


def test_parallel_requests_share_one_fetch():
    ring = KeyRing(clock=Clock())
    calls, both = [], threading.Barrier(2)

    def slow_fetch():
        calls.append(1)
        try:
            both.wait(0.2)  # a second fetch at the same time would meet us here
        except threading.BrokenBarrierError:
            pass
        return ring.jwks()

    verifier = JwksVerifier(slow_fetch, ring.issuer, ring.audience, clock=ring.clock)
    token = ring.sign("u")
    threads = [threading.Thread(target=verifier.verify, args=(token,)) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(calls) == 1


def test_a_slow_refetch_does_not_hold_up_requests_with_a_known_key():
    clock = Clock()
    ring = KeyRing(clock=clock)
    asked, answer = threading.Event(), threading.Event()

    def fetch():
        if clock.t > start:
            asked.set()
            answer.wait(30)  # the issuer takes its time
        return ring.jwks()

    start, results = clock.t, []
    verifier = JwksVerifier(fetch, ring.issuer, ring.audience, clock=clock)
    good = ring.sign("u")
    verifier.verify(good)
    clock.t += 31
    forged = jwt.encode({"sub": "u"}, "x" * 32, algorithm="HS256", headers={"kid": "random-1"})

    def attack():
        with pytest.raises(UnknownKey):
            verifier.verify(forged)

    attacker = threading.Thread(target=attack)
    attacker.start()
    assert asked.wait(30)
    user = threading.Thread(target=lambda: results.append(verifier.verify(good)["sub"]))
    user.start()
    user.join(10)
    served_meanwhile = list(results)
    answer.set()
    attacker.join()
    user.join()
    assert served_meanwhile == ["u"]


def test_verifier_ignores_encryption_keys_and_disallowed_algorithms_and_needs_a_kid():
    clock = Clock()
    ring = KeyRing(clock=clock)
    jwks = ring.jwks()
    jwks["keys"].append({**jwks["keys"][0], "kid": "enc-1", "use": "enc"})
    jwks["keys"].append({**jwks["keys"][0], "kid": "weird", "alg": "ES512"})
    verifier = JwksVerifier(lambda: jwks, ring.issuer, ring.audience, clock=clock)
    verifier.verify(ring.sign("u"))
    assert "enc-1" not in verifier.keys and "weird" not in verifier.keys
    no_kid = jwt.encode({"sub": "u"}, ring.active.pair.signing, algorithm="ES256")
    with pytest.raises(jwt.InvalidTokenError, match="no kid"):
        verifier.verify(no_kid)


def test_verifier_checks_issuer_audience_and_required_claims():
    clock = Clock()
    ring = KeyRing(clock=clock)
    verifier = JwksVerifier(ring.jwks, "https://other.test", ring.audience, clock=clock)
    with pytest.raises(jwt.InvalidIssuerError):
        verifier.verify(ring.sign("u"))
    verifier = JwksVerifier(ring.jwks, ring.issuer, ring.audience, clock=clock)
    with pytest.raises(jwt.InvalidAudienceError):
        verifier.verify(ring.sign("u", {"aud": "another-api"}))
    for claim in ("exp", "iat", "iss", "aud", "sub"):
        claims = {"iss": ring.issuer, "aud": ring.audience, "sub": "u", "iat": int(clock.t), "exp": int(clock.t) + 60}
        del claims[claim]
        bare = jwt.encode(claims, ring.active.pair.signing, algorithm="ES256", headers={"kid": ring.active.kid})
        with pytest.raises(jwt.MissingRequiredClaimError, match=claim):
            verifier.verify(bare)


# ---------------------------------------------------------------- HTTP
def test_me_answers_503_while_the_issuer_is_unreachable():
    ring = KeyRing()
    client = TestClient(create_app(ring, jwks_url="http://127.0.0.1:9/jwks.json"), raise_server_exceptions=False)
    resp = client.get("/me", headers={"Authorization": f"Bearer {ring.sign('u')}"})
    assert resp.status_code == 503  # not 401: the token may be fine, we could not check it


def test_api_issues_publishes_rotates_and_verifies():
    clock = Clock()
    ring = KeyRing(clock=clock)
    client = TestClient(create_app(ring, admin=True))
    assert client.get("/healthz").json() == {"status": "ok"}
    resp = client.get("/.well-known/jwks.json")
    assert resp.headers["cache-control"] == "public, max-age=300" and len(resp.json()["keys"]) == 2
    old = client.post("/token", json={"sub": "alice"}).json()["access_token"]
    assert client.post("/admin/rotate").status_code == 409  # the next key is not old enough
    clock.t += 300
    states = client.post("/admin/rotate").json()
    assert len(states["retiring"]) == 1
    new = client.post("/token", json={"sub": "alice"}).json()["access_token"]
    for t in (old, new):
        assert client.get("/me", headers={"Authorization": f"Bearer {t}"}).json()["sub"] == "alice"
    assert client.post("/admin/purge", json={"force": True}).json()["removed"]
    app_verifier = client.app.state.verifier
    clock.t += app_verifier.cache_ttl
    assert client.get("/me", headers={"Authorization": f"Bearer {old}"}).status_code == 401
    assert client.get("/me").status_code == 401


def test_admin_routes_are_absent_unless_enabled():
    client = TestClient(create_app(KeyRing(clock=Clock())))
    assert client.post("/admin/rotate").status_code == 404


def test_env_app_builds(monkeypatch):
    import importlib

    monkeypatch.setenv("LAB_ADMIN", "1")
    monkeypatch.setenv("VERIFIER_CACHE_TTL", "0")
    import jwt_anatomy.api as api

    mod = importlib.reload(api)
    assert any(r.path == "/admin/rotate" for r in mod.app.routes)
