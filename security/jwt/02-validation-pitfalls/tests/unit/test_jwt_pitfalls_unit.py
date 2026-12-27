"""Unit: every attack succeeds against the naive validator and fails against the strict one.

Author: Animesh Kumar Dubey
"""

import sys
import threading

import jwt
import pytest
from fastapi.testclient import TestClient

from jwt_pitfalls import attacks
from jwt_pitfalls.api import create_app
from jwt_pitfalls.keystores import SafeSqlKeyStore, SqlKeyStore, create_key_db
from jwt_pitfalls.lab import AUDIENCE, ISSUER, ROBOTS, Lab
from jwt_pitfalls.naive import Rejected as NaiveRejected
from jwt_pitfalls.strict import Rejected, StrictValidator, TrustedKey

ADMIN = {"iss": ISSUER, "aud": AUDIENCE, "sub": "attacker", "role": "admin"}


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture(scope="module")
def lab():
    return Lab(clock=Clock())


def accepted(validator, token):
    try:
        return validator.validate(token)
    except (NaiveRejected, Rejected):
        return None


def test_a_legitimate_token_passes_all_three(lab):
    token = lab.issue("alice")
    for v in (lab.naive_sql, lab.naive_files, lab.strict):
        assert accepted(v, token)["sub"] == "alice"


# ------------------------------------------------------------------ the attacks
def test_alg_none(lab):
    forged = attacks.alg_none(ADMIN)
    assert forged.endswith(".")
    assert accepted(lab.naive_sql, forged)["role"] == "admin"
    with pytest.raises(Rejected, match="malformed kid"):
        lab.strict.validate(forged)
    # even with a valid kid in the header, the key's algorithm decides
    header_kid = attacks.alg_none(ADMIN).split(".")
    from jwt_pitfalls.tokens import segment

    with_kid = f"{segment({'alg': 'none', 'kid': 'rsa-1'})}.{header_kid[1]}."
    with pytest.raises(Rejected, match="does not match"):
        lab.strict.validate(with_kid)


def test_algorithm_confusion_rsa_public_key_as_hmac_secret(lab):
    forged = attacks.alg_confusion(lab.public_pem, ADMIN)
    assert accepted(lab.naive_sql, forged)["role"] == "admin"
    assert accepted(lab.naive_files, forged)["role"] == "admin"
    with pytest.raises(Rejected, match="'HS256' does not match key rsa-1"):
        lab.strict.validate(forged)


def test_pyjwt_itself_refuses_a_pem_as_an_hmac_secret(lab):
    forged = attacks.alg_confusion(lab.public_pem, ADMIN)
    with pytest.raises(jwt.InvalidKeyError):
        jwt.decode(forged, lab.public_pem, algorithms=["HS256", "RS256"], audience=AUDIENCE)


def test_kid_path_traversal_turns_a_public_file_into_the_key(lab):
    forged = attacks.kid_path_traversal(ROBOTS, ADMIN)
    assert accepted(lab.naive_files, forged)["role"] == "admin"
    with pytest.raises(Rejected, match="malformed kid"):
        lab.strict.validate(forged)


def test_kid_sql_injection_returns_a_key_the_attacker_chose(lab):
    forged = attacks.kid_sql_injection(ADMIN)
    assert accepted(lab.naive_sql, forged)["role"] == "admin"
    with pytest.raises(Rejected, match="malformed kid"):
        lab.strict.validate(forged)
    safe = SafeSqlKeyStore(lab.db)
    with pytest.raises(KeyError):
        safe.lookup("nope' UNION SELECT 'attacker-key")
    with pytest.raises(KeyError):
        safe.lookup("rsa-2")
    assert safe.lookup("rsa-1") == lab.public_pem


@pytest.mark.parametrize("store", [SqlKeyStore, SafeSqlKeyStore])
def test_parallel_lookups_get_the_key_of_their_own_kid(store):
    db = create_key_db(b"key of rsa-1")
    db.execute("INSERT INTO jwt_keys VALUES ('rsa-2', 'key of rsa-2')")
    keys, wrong = store(db), []

    def look_up(kid):
        for _ in range(3000):
            try:
                got = keys.lookup(kid)
            except Exception as e:  # noqa: BLE001 (sqlite3 raises half a dozen kinds here)
                got = repr(e)
            if got != f"key of {kid}".encode():
                wrong.append((kid, got))

    threads = [threading.Thread(target=look_up, args=(kid,)) for kid in ("rsa-1", "rsa-2") * 4]
    interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)  # change threads as often as possible
    try:
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        sys.setswitchinterval(interval)
    assert wrong == []


@pytest.mark.parametrize("omit", ["exp", "aud", "iss", "iat", "sub"])
def test_missing_claims(lab, omit):
    token = lab.issue("alice", omit=(omit,))
    assert accepted(lab.naive_sql, token) is not None
    with pytest.raises(Rejected, match="MissingRequiredClaimError"):
        lab.strict.validate(token)


def test_token_for_another_audience_is_replayed(lab):
    token = lab.issue("alice", aud="billing-api")
    assert accepted(lab.naive_sql, token)["sub"] == "alice"
    with pytest.raises(Rejected, match="InvalidAudienceError"):
        lab.strict.validate(token)


def test_token_from_another_issuer_on_the_same_keys(lab):
    token = lab.issue("alice", iss="https://tenant-b.issuer.lab.test")
    assert accepted(lab.naive_sql, token)["sub"] == "alice"
    with pytest.raises(Rejected, match="InvalidIssuerError"):
        lab.strict.validate(token)


def test_expired_tokens_and_the_leeway(lab):
    expired_long_ago = lab.issue("alice", ttl=300, skew=-3600)
    assert accepted(lab.naive_sql, expired_long_ago)["sub"] == "alice"  # forever valid
    with pytest.raises(Rejected, match="expired"):
        lab.strict.validate(expired_long_ago)
    just_expired = lab.issue("alice", ttl=300, skew=-310)  # 10 s past exp, inside the 30 s leeway
    assert lab.strict.validate(just_expired)["sub"] == "alice"
    past_leeway = lab.issue("alice", ttl=300, skew=-331)
    with pytest.raises(Rejected, match="expired"):
        lab.strict.validate(past_leeway)


def test_clock_skew_between_issuer_and_api(lab):
    ahead_20 = lab.issue("alice", skew=20)   # issuer clock 20 s ahead: tolerated
    assert lab.strict.validate(ahead_20)["sub"] == "alice"
    ahead_90 = lab.issue("alice", skew=90)   # 90 s ahead: rejected, fix NTP rather than the leeway
    with pytest.raises(Rejected, match="future"):
        lab.strict.validate(ahead_90)
    future_nbf = lab.issue("alice", nbf=int(lab.clock()) + 120)
    with pytest.raises(Rejected, match="future"):
        lab.strict.validate(future_nbf)


def test_lifetime_cap_non_numeric_times_and_crit(lab):
    with pytest.raises(Rejected, match="lifetime"):
        lab.strict.validate(lab.issue("alice", ttl=30 * 86400))
    bad_nbf = lab.issue("alice", nbf="soon")
    with pytest.raises(Rejected):
        lab.strict.validate(bad_nbf)
    crit = jwt.encode({"sub": "a"}, lab.private, algorithm="RS256", headers={"kid": "rsa-1", "crit": ["exp"]})
    with pytest.raises(Rejected, match="critical"):
        lab.strict.validate(crit)


def test_strict_rejects_garbage_unknown_kids_and_a_huge_leeway(lab):
    with pytest.raises(Rejected, match="malformed"):
        lab.strict.validate("not-a-token")
    other = jwt.encode({"sub": "a"}, lab.private, algorithm="RS256", headers={"kid": "rsa-9"})
    with pytest.raises(Rejected, match="unknown kid"):
        lab.strict.validate(other)
    with pytest.raises(ValueError, match="leeway"):
        StrictValidator([TrustedKey("k", "RS256", None)], ISSUER, AUDIENCE, leeway=86400)


def test_strict_rejects_a_bad_signature(lab):
    token = lab.issue("alice")
    head, body, sig = token.split(".")
    flipped = sig[:-2] + ("AA" if sig[-2:] != "AA" else "BB")
    with pytest.raises(Rejected, match="Signature"):
        lab.strict.validate(f"{head}.{body}.{flipped}")


def test_naive_rejects_only_what_it_cannot_parse(lab):
    for bad in ("a.b", "x.y.z"):
        with pytest.raises(NaiveRejected):
            lab.naive_sql.validate(bad)
    from jwt_pitfalls.tokens import segment

    weird = f"{segment({'alg': 'PS256', 'kid': 'rsa-1'})}.{segment({'sub': 'a'})}.AA"
    with pytest.raises(NaiveRejected, match="unsupported"):
        lab.naive_sql.validate(weird)
    hs_wrong = jwt.encode({"a": 1}, "w" * 32, algorithm="HS256", headers={"kid": "rsa-1"})
    with pytest.raises(NaiveRejected, match="bad HMAC"):
        lab.naive_sql.validate(hs_wrong)
    with pytest.raises(NaiveRejected):
        lab.naive_sql.validate(jwt.encode({"a": 1}, "k" * 32, algorithm="HS256", headers={"kid": "nope"}))


# ------------------------------------------------------------------ over HTTP (in process)
def test_http_endpoints():
    lab = Lab()
    client = TestClient(create_app(lab))
    assert client.get("/healthz").json() == {"status": "ok"}
    pem = client.get("/.well-known/public.pem").text.encode()
    robots = client.get("/static/robots.txt").text.encode()
    legit = client.post("/token", json={"sub": "alice"}).json()["access_token"]
    cases = {
        "legit": ("/strict/me", legit, 200),
        "none": ("/naive/me", attacks.alg_none(ADMIN), 200),
        "confusion": ("/naive/me", attacks.alg_confusion(pem, ADMIN), 200),
        "traversal": ("/naive-files/me", attacks.kid_path_traversal(robots, ADMIN), 200),
        "sql": ("/naive/me", attacks.kid_sql_injection(ADMIN), 200),
    }
    for name, (path, token, code) in cases.items():
        resp = client.get(path, headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == code, name
        if name != "legit":
            assert resp.json()["role"] == "admin"
            strict = client.get("/strict/me", headers={"Authorization": f"Bearer {token}"})
            assert strict.status_code == 401, name
    assert client.get("/strict/me").status_code == 401
