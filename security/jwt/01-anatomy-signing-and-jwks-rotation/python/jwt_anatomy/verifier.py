"""A resource server's side of JWKS: cache the key set, refetch on an unknown kid, but not too often.

Author: Animesh Kumar Dubey

Four rules, each tested:

1. the JWKS is cached for ``cache_ttl`` seconds (the issuer's ``Cache-Control: max-age``);
2. a token with an unknown ``kid`` triggers one refetch (the issuer may have rotated);
3. refetches are rate limited (``min_refetch_interval``), so a flood of tokens with random kids
   cannot turn every request into a call to the issuer;
4. a failed fetch counts too: while the issuer is unreachable it is asked once per interval, cached
   keys work until ``cache_ttl``, and after that ``KeysUnavailable`` says "ask me later", not "bad token".

The algorithm comes from the JWK (``alg``), never from the token header.
"""

from __future__ import annotations

import threading
import time
from typing import Callable

import httpx
import jwt


class UnknownKey(jwt.InvalidTokenError):
    """No key with this kid, even after a refetch (or a refetch was rate limited)."""


class KeysUnavailable(Exception):
    """The issuer's JWKS cannot be fetched and no fresh copy is cached: we cannot tell if the token is good."""


class JwksVerifier:
    def __init__(self, fetch: Callable[[], dict], issuer: str, audience: str, clock: Callable[[], float] = time.time,
                 cache_ttl: float = 300, min_refetch_interval: float = 30, leeway: float = 30,
                 allowed_algorithms: tuple[str, ...] = ("RS256", "ES256", "EdDSA")) -> None:
        self.fetch, self.issuer, self.audience, self.clock = fetch, issuer, audience, clock
        self.cache_ttl, self.min_refetch_interval, self.leeway = cache_ttl, min_refetch_interval, leeway
        self.allowed = allowed_algorithms
        self.keys: dict[str, jwt.PyJWK] = {}
        self.fetched_at: float | None = None
        self.failed_at: float | None = None
        self._lock = threading.Lock()  # parallel requests wait for one fetch instead of each making their own
        self.fetches = 0

    def _refresh(self) -> None:
        jwks = self.fetch()
        keys = {}
        for raw in jwks.get("keys", []):
            if raw.get("use", "sig") != "sig" or raw.get("alg") not in self.allowed or "kid" not in raw:
                continue  # ignore encryption keys, unknown algorithms and keys without a kid
            keys[raw["kid"]] = jwt.PyJWK(raw)
        self.keys, self.fetched_at, self.fetches = keys, self.clock(), self.fetches + 1

    def _try_refresh(self, now: float) -> bool:
        if self.failed_at is not None and now - self.failed_at < self.min_refetch_interval:
            return False
        try:
            self._refresh()
        except Exception:  # connection, HTTP status, JSON or a malformed key: the old set stays
            self.failed_at = now
            return False
        self.failed_at = None
        return True

    def _key_for(self, kid: str) -> jwt.PyJWK:
        fetched_at, key = self.fetched_at, self.keys.get(kid)
        if key and fetched_at is not None and self.clock() - fetched_at < self.cache_ttl:
            return key  # without the lock: somebody else's unknown kid and a slow issuer must not hold this up
        with self._lock:
            now = self.clock()
            if self.fetched_at is None or now - self.fetched_at >= self.cache_ttl:
                if not self._try_refresh(now):
                    raise KeysUnavailable("the issuer's JWKS cannot be fetched")
            elif kid not in self.keys and now - self.fetched_at >= self.min_refetch_interval:
                self._try_refresh(now)
            if kid not in self.keys:
                raise UnknownKey(f"no key {kid!r} in the issuer's JWKS")
            return self.keys[kid]

    def verify(self, token: str) -> dict:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if not isinstance(kid, str):
            raise jwt.InvalidTokenError("token has no kid")
        key = self._key_for(kid)
        claims = jwt.decode(token, key.key, algorithms=[key.algorithm_name], audience=self.audience,
                            issuer=self.issuer, options={"require": ["exp", "iat", "iss", "aud", "sub"],
                                                         "verify_exp": False, "verify_nbf": False,
                                                         "verify_iat": False})
        # Time checks use the injected clock (PyJWT reads the wall clock), with the same leeway.
        now = self.clock()
        if not isinstance(claims["exp"], (int, float)) or claims["exp"] + self.leeway <= now:
            raise jwt.ExpiredSignatureError("token has expired")
        if isinstance(claims.get("nbf"), (int, float)) and claims["nbf"] - self.leeway > now:
            raise jwt.ImmatureSignatureError("token is not valid yet")
        return claims


def http_fetch(url: str) -> Callable[[], dict]:
    def fetch() -> dict:
        resp = httpx.get(url, timeout=5)
        resp.raise_for_status()
        return resp.json()

    return fetch
