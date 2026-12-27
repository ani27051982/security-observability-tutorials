"""Unit: what a JWE hides, what it does not prove, and the strict consumer's rules.

Author: Animesh Kumar Dubey
"""

import base64
import json
import warnings

import pytest
from fastapi.testclient import TestClient
from joserfc.jwk import ECKey, OctKey

from jwt_jwe import nested
from jwt_jwe.api import create_app
from jwt_jwe.nested import AUDIENCE, ISSUER, Issuer, NaiveConsumer, Recipient, Rejected, StrictConsumer

NOW = 1_800_000_000  # the strict consumer gets this as its clock, so a slow run cannot expire a token
CLAIMS = {"iss": ISSUER, "aud": AUDIENCE, "sub": "alice", "email": "alice@example.test", "iat": NOW, "exp": NOW + 300}
ADMIN = {**CLAIMS, "sub": "attacker", "role": "admin"}


@pytest.fixture(scope="module")
def parties():
    issuer, recipient = Issuer(), Recipient()
    return issuer, recipient, NaiveConsumer(recipient), StrictConsumer(recipient, issuer.public_jwk(), clock=lambda: NOW)


def b64json(segment):
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def test_a_jws_payload_is_readable_by_anyone(parties):
    issuer, *_ = parties
    assert b64json(issuer.sign(CLAIMS).split(".")[1])["email"] == "alice@example.test"


def test_nested_token_hides_the_claims_and_shows_its_structure(parties):
    issuer, recipient, _, strict = parties
    token = nested.issue_nested(issuer, recipient.public_jwk(), CLAIMS)
    segments = token.split(".")
    assert len(segments) == 5  # header . encrypted key . iv . ciphertext . tag
    assert b64json(segments[0]) == {"alg": "RSA-OAEP-256", "enc": "A256GCM", "kid": "enc-1", "cty": "JWT"}
    assert b"alice" not in base64.urlsafe_b64decode(segments[3] + "==")
    assert len(base64.urlsafe_b64decode(segments[1] + "==")) == 256  # CEK wrapped with RSA-2048
    assert len(base64.urlsafe_b64decode(segments[2] + "==")) == 12   # GCM nonce
    assert len(base64.urlsafe_b64decode(segments[4] + "==")) == 16   # GCM tag
    assert strict.consume(token)["email"] == "alice@example.test"


def test_encryption_is_not_authentication(parties):
    """The encryption key is public: anyone can encrypt claims to it."""
    _, recipient, naive, strict = parties
    forged = nested.encrypt(json.dumps(ADMIN), recipient.public_jwk(), cty=None)
    assert naive.consume(forged)["role"] == "admin"
    with pytest.raises(Rejected, match="cty"):
        strict.consume(forged)
    forged_cty = nested.encrypt(json.dumps(ADMIN), recipient.public_jwk())
    with pytest.raises(Rejected, match="does not carry a signed JWT"):
        strict.consume(forged_cty)


def test_a_jws_signed_by_someone_else_inside_is_rejected(parties):
    issuer, recipient, naive, strict = parties
    mallory = Issuer(ECKey.generate_key("P-256", parameters={"kid": "sig-1"}))
    forged = nested.issue_nested(mallory, recipient.public_jwk(), ADMIN)
    assert naive.consume(forged)["role"] == "admin"   # naive reads the inner payload unverified
    with pytest.raises(Rejected, match="inner signature"):
        strict.consume(forged)
    # the trusted key signed it, but the header names another kid: refuse, do not guess
    with pytest.raises(Rejected, match="unknown key"):
        strict.consume(_with_kid(issuer, recipient, "sig-x"))


def _with_kid(issuer, recipient, kid):
    from joserfc import jws

    signed = jws.serialize_compact({"alg": "ES256", "kid": kid}, json.dumps(CLAIMS), issuer.key, algorithms=["ES256"])
    return nested.encrypt(signed, recipient.key)


def test_tampering_with_any_jwe_part_breaks_decryption(parties):
    issuer, recipient, _, strict = parties
    token = nested.issue_nested(issuer, recipient.key, CLAIMS)
    parts = token.split(".")
    for i in (0, 2, 3, 4):  # header is AAD; iv, ciphertext and tag are checked by GCM
        tampered = list(parts)
        tampered[i] = tampered[i][:-3] + ("AAA" if tampered[i][-3:] != "AAA" else "BBB")
        with pytest.raises(Rejected):
            strict.consume(".".join(tampered))


def test_deprecated_and_unexpected_algorithms_are_refused(parties):
    issuer, recipient, naive, strict = parties
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        rsa15 = nested.encrypt(issuer.sign(CLAIMS), recipient.key, alg="RSA1_5")
        assert naive.consume(rsa15)["sub"] == "alice"   # padding-oracle prone RSA1_5 accepted
    with pytest.raises(Rejected, match="decryption failed"):
        strict.consume(rsa15)
    cbc = nested.encrypt(issuer.sign(CLAIMS), recipient.key, enc="A128CBC-HS256")
    with pytest.raises(Rejected, match="decryption failed"):
        strict.consume(cbc)
    with pytest.raises(Rejected, match="5 segments"):
        strict.consume(issuer.sign(CLAIMS))       # a bare JWS where a JWE is required


@pytest.mark.parametrize("change,reason", [({"iss": "https://evil.test"}, "issuer"), ({"aud": "other"}, "audience"),
                                           ({"exp": NOW - 3600}, "expired"), ({"exp": None}, "missing exp")])
def test_inner_claims_are_checked(parties, change, reason):
    issuer, recipient, _, strict = parties
    claims = {k: v for k, v in {**CLAIMS, **change}.items() if v is not None}
    with pytest.raises(Rejected, match=reason):
        strict.consume(nested.issue_nested(issuer, recipient.key, claims))


def test_audience_may_be_a_list(parties):
    issuer, recipient, _, strict = parties
    assert strict.consume(nested.issue_nested(issuer, recipient.key, {**CLAIMS, "aud": ["x", AUDIENCE]}))["sub"] == "alice"


def test_naive_consumer_rejects_only_garbage(parties):
    _, _, naive, _ = parties
    with pytest.raises(Rejected):
        naive.consume("a.b.c.d.e")


def test_malformed_tokens_are_a_401_not_a_500(parties):
    client = TestClient(create_app(), raise_server_exceptions=False)
    token = client.post("/token", json={"sub": "alice"}).json()["access_token"].split(".")
    for i in range(5):
        for bad in ("a", "", "%", "\xe9"):  # one character is no base64url, and a header may hold any byte
            broken = ".".join([*token[:i], bad, *token[i + 1:]]).encode("latin-1")
            assert client.get("/strict/me", headers={"Authorization": b"Bearer " + broken}).status_code == 401, (i, bad)


def test_dir_encryption_for_self_issued_tokens():
    key = OctKey.generate_key(256)
    token = nested.self_encrypted(CLAIMS, key)
    assert token.split(".")[1] == ""  # no encrypted key with "dir"
    assert nested.open_self_encrypted(token, key)["sub"] == "alice"
    with pytest.raises(Exception):
        nested.open_self_encrypted(token, OctKey.generate_key(256))


def test_sizes_grow_with_encryption():
    s = nested.sizes(CLAIMS)
    jws_len = s["JWS ES256"]
    assert s["JWE RSA-OAEP-256 + A256GCM (nested JWS)"] > jws_len * 1.5
    assert s["JWE ECDH-ES+A256KW + A256GCM (nested JWS)"] < s["JWE RSA-OAEP-256 + A256GCM (nested JWS)"]
    assert s["JWE dir + A256GCM (claims only, self-issued)"] < jws_len


def test_http():
    client = TestClient(create_app())
    assert client.get("/healthz").json() == {"status": "ok"}
    enc_jwk = client.get("/.well-known/jwks.json").json()["keys"][0]
    assert enc_jwk["use"] == "enc" and "d" not in enc_jwk
    token = client.post("/token", json={"sub": "alice"}).json()["access_token"]
    assert client.get("/strict/me", headers={"Authorization": f"Bearer {token}"}).json()["email"] == "alice@example.test"
    forged = nested.encrypt(json.dumps(ADMIN), enc_jwk, cty=None)
    assert client.get("/naive/me", headers={"Authorization": f"Bearer {forged}"}).json()["role"] == "admin"
    assert client.get("/strict/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_env_app(monkeypatch):
    import importlib

    monkeypatch.setenv("TRUSTED_ISSUER_JWK", json.dumps(Issuer().public_jwk()))
    import jwt_jwe.api as api

    assert importlib.reload(api).app.title.startswith("JWE")
