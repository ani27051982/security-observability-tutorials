"""Regression: token sizes per algorithm, JWK shapes and a rotation timeline against golden files.

Author: Animesh Kumar Dubey
"""

import re

from testkit import golden

from jwt_anatomy import algorithms
from jwt_anatomy.keyring import KeyRing
from jwt_anatomy.verifier import JwksVerifier, UnknownKey


def test_token_sizes_per_algorithm():
    golden(__file__, "token_sizes.json", algorithms.size_table())


def test_public_jwk_members_per_algorithm():
    shapes = {}
    for alg in ("RS256", "ES256", "EdDSA"):
        jwk = algorithms.public_jwk(algorithms.new_keypair(alg), "k1")
        shapes[alg] = {k: (jwk[k] if k in {"kty", "crv", "alg", "use", "e", "key_ops"} else f"<{len(jwk[k])} chars>")
                       for k in sorted(jwk)}
    golden(__file__, "jwk_shapes.json", shapes)


def test_rotation_timeline():
    """What the JWKS holds and which tokens verify, step by step (kids reduced to their serial)."""
    t = [1_700_000_000.0]
    ring = KeyRing(clock=lambda: t[0], token_ttl=300, max_skew=60, jwks_cache_ttl=300)
    verifier = JwksVerifier(ring.jwks, ring.issuer, ring.audience, clock=lambda: t[0], cache_ttl=0)
    serial = lambda kid: re.match(r"es256-(\d+)-", kid).group(1)  # noqa: E731
    tokens, rows = {}, []

    def snap(event):
        ok = {}
        for name, tok in tokens.items():
            try:
                verifier.verify(tok)
                ok[name] = "valid"
            except UnknownKey:
                ok[name] = "unknown kid"
            except Exception as e:  # expired and friends
                ok[name] = type(e).__name__
        rows.append({"t": int(t[0] - 1_700_000_000), "event": event,
                     "jwks": {s: [serial(k) for k in ks] for s, ks in ring.states().items()}, "tokens": ok})

    tokens["A (key 1)"] = ring.sign("u")
    snap("start: key 1 active, key 2 pre-published")
    t[0] += 300
    ring.rotate()
    tokens["B (key 2)"] = ring.sign("u")
    snap("rotate: key 2 active, key 1 retiring until t=960")
    t[0] += 300
    snap("t=600: A expired (exp 300 + 30 s leeway), B valid, key 1 still published")
    ring.purge()
    snap("purge before t=960 removes nothing")
    t[0] += 360
    removed = ring.purge()
    snap(f"t=960: purge removes {len(removed)} key")
    golden(__file__, "rotation_timeline.json", rows)
