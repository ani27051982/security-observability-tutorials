"""A signing key ring with kid, pre-publication and an overlap window.

Author: Animesh Kumar Dubey

Key states, in order: ``next`` (published in the JWKS, not signing yet), ``active`` (signs and is
published), ``retiring`` (published only so tokens it signed still verify), then removed.

Two waits make rotation safe, and both are derived, not guessed:

* **pre-publication**: a new key must sit in the JWKS for at least the verifiers' JWKS cache TTL
  before it signs, or a verifier with a cached JWKS sees an unknown ``kid``;
* **overlap**: the old key stays published for ``token_ttl + max_skew + jwks_cache_ttl`` after it
  stops signing, so every token it signed has expired (with skew) before any verifier forgets it.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

import jwt

from .algorithms import KeyPair, new_keypair, public_jwk


class RotationTooEarly(RuntimeError):
    """The next key has not been published long enough for cached JWKS copies to include it."""


@dataclass
class ManagedKey:
    kid: str
    pair: KeyPair
    state: str
    published_at: float
    retire_at: float | None = None


@dataclass
class KeyRing:
    alg: str = "ES256"
    clock: Callable[[], float] = time.time
    token_ttl: int = 300
    max_skew: int = 60
    jwks_cache_ttl: int = 300
    prepublish: bool = True
    issuer: str = "https://issuer.lab.test"
    audience: str = "lab-api"
    keys: list[ManagedKey] = field(default_factory=list)
    _serial: int = 0

    def __post_init__(self) -> None:
        if self.alg == "HS256":
            raise ValueError("a JWKS key ring needs an asymmetric algorithm (RS256, ES256 or EdDSA)")
        self._add("active")
        if self.prepublish:
            self._add("next")

    @property
    def overlap(self) -> int:
        return self.token_ttl + self.max_skew + self.jwks_cache_ttl

    def _add(self, state: str) -> ManagedKey:
        self._serial += 1
        pair = new_keypair(self.alg)
        # serial + RFC 7638 thumbprint: readable order, unique per key, reveals nothing secret.
        kid = f"{self.alg.lower()}-{self._serial:03d}-{_thumbprint(pair)[:12]}"
        key = ManagedKey(kid, pair, state, self.clock())
        self.keys.append(key)
        return key

    def by_state(self, state: str) -> list[ManagedKey]:
        return [k for k in self.keys if k.state == state]

    @property
    def active(self) -> ManagedKey:
        return self.by_state("active")[0]

    def rotate(self) -> ManagedKey:
        """Retire the active key into the overlap window and promote the next one."""
        now = self.clock()
        old = self.active
        if self.prepublish:
            nxt = self.by_state("next")[0]
            waited = now - nxt.published_at
            if waited < self.jwks_cache_ttl:
                raise RotationTooEarly(f"{nxt.kid} published {waited:.0f}s ago, caches keep JWKS "
                                       f"for {self.jwks_cache_ttl}s")
            nxt.state = "active"
            self._add("next")
        else:
            self._add("active")
        old.state, old.retire_at = "retiring", now + self.overlap
        return self.active

    def purge(self, force: bool = False) -> list[str]:
        """Drop retiring keys whose overlap has passed (``force`` drops them now: an emergency)."""
        now = self.clock()
        gone = [k for k in self.keys if k.state == "retiring" and (force or (k.retire_at or 0) <= now)]
        self.keys = [k for k in self.keys if k not in gone]
        return [k.kid for k in gone]

    def compromise(self, kid: str) -> None:
        """A leaked key leaves the JWKS at once: its tokens stop verifying as soon as cached copies expire.

        The next key takes over if the leaked one was signing: verifiers know it already.
        """
        self.keys = [k for k in self.keys if k.kid != kid]
        waiting = self.by_state("next")
        if not self.by_state("active"):
            if waiting:
                waiting.pop().state = "active"
            else:
                self._add("active")
        if self.prepublish and not waiting:
            self._add("next")

    def jwks(self) -> dict:
        return {"keys": [public_jwk(k.pair, k.kid) for k in self.keys]}

    def sign(self, sub: str, extra: dict | None = None) -> str:
        now = int(self.clock())
        claims = {"iss": self.issuer, "aud": self.audience, "sub": sub, "iat": now,
                  "exp": now + self.token_ttl, **(extra or {})}
        key = self.active
        return jwt.encode(claims, key.pair.signing, algorithm=self.alg, headers={"kid": key.kid})

    def states(self) -> dict[str, list[str]]:
        return {s: [k.kid for k in self.by_state(s)] for s in ("next", "active", "retiring")}


def _thumbprint(pair: KeyPair) -> str:
    import hashlib
    import json

    from .anatomy import b64url_encode

    jwk = public_jwk(pair, "x")
    required = {"RSA": ("e", "kty", "n"), "EC": ("crv", "kty", "x", "y"), "OKP": ("crv", "kty", "x")}[jwk["kty"]]
    canonical = json.dumps({k: jwk[k] for k in required}, separators=(",", ":"), sort_keys=True)
    return b64url_encode(hashlib.sha256(canonical.encode()).digest())

