"""HS256, RS256, ES256 and EdDSA side by side: keys, tokens, sizes and speed.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

ALGORITHMS = ("HS256", "RS256", "ES256", "EdDSA")
SYMMETRIC = {"HS256"}


@dataclass(frozen=True)
class KeyPair:
    alg: str
    signing: Any
    verifying: Any


def new_keypair(alg: str) -> KeyPair:
    """A fresh key for ``alg``. HS256 uses one 256-bit secret for both signing and verifying."""
    if alg == "HS256":
        import secrets

        secret = secrets.token_bytes(32)
        return KeyPair(alg, secret, secret)
    if alg == "RS256":
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    elif alg == "ES256":
        priv = ec.generate_private_key(ec.SECP256R1())
    elif alg == "EdDSA":
        priv = ed25519.Ed25519PrivateKey.generate()
    else:
        raise ValueError(f"unsupported algorithm {alg}")
    return KeyPair(alg, priv, priv.public_key())


def public_jwk(pair: KeyPair, kid: str) -> dict:
    """The public half as a JWK. A symmetric key has no public half, so it is never published."""
    if pair.alg in SYMMETRIC:
        raise ValueError("an HS256 secret must never be published: whoever can verify can also sign")
    jwk = jwt.get_algorithm_by_name(pair.alg).to_jwk(pair.verifying, as_dict=True)
    return {**jwk, "kid": kid, "alg": pair.alg, "use": "sig"}


def sign(pair: KeyPair, claims: dict, kid: str) -> str:
    return jwt.encode(claims, pair.signing, algorithm=pair.alg, headers={"kid": kid})


def verify(pair: KeyPair, token: str) -> dict:
    """Verify with the algorithm taken from the key, never from the token header."""
    return jwt.decode(token, pair.verifying, algorithms=[pair.alg], options={"verify_aud": False})


SAMPLE_CLAIMS = {"iss": "https://issuer.lab.test", "sub": "user-42", "aud": "lab-api",
                 "iat": 1_700_000_000, "exp": 1_700_000_300, "scope": "orders:read"}


def size_table(claims: dict | None = None) -> dict[str, dict[str, int]]:
    """Bytes on the wire per algorithm for the same claims (deterministic: lengths do not vary)."""
    claims = claims or SAMPLE_CLAIMS
    table = {}
    for alg in ALGORITHMS:
        pair = new_keypair(alg)
        token = sign(pair, claims, kid="k1")
        head, body, sig = token.split(".")
        table[alg] = {"header_chars": len(head), "payload_chars": len(body), "signature_chars": len(sig),
                      "token_chars": len(token)}
    return table


def benchmark(iterations: int = 200) -> dict[str, dict[str, float]]:
    """Median-free quick timing in microseconds per operation (machine dependent, not golden)."""
    result = {}
    for alg in ALGORITHMS:
        pair = new_keypair(alg)
        start = time.perf_counter()
        tokens = [sign(pair, SAMPLE_CLAIMS, "k1") for _ in range(iterations)]
        signed = time.perf_counter()
        for t in tokens:
            jwt.decode(t, pair.verifying, algorithms=[alg], options={"verify_exp": False, "verify_aud": False})
        verified = time.perf_counter()
        result[alg] = {"sign_us": (signed - start) / iterations * 1e6,
                       "verify_us": (verified - signed) / iterations * 1e6}
    return result
