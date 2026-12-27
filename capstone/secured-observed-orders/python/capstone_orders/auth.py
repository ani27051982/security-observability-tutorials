"""OIDC resource server: validate a bearer token against the issuer's keys, and say why it failed.

Author: Animesh Kumar Dubey

Checks, in order: a well-formed JWT; ``alg`` is RS256 (never ``none``, never HS256 with the
public key as the secret); the ``kid`` is one of the issuer's keys (refetch the JWKS once, at most
every 30 s, when it is not: keys rotate; every second while the issuer does not answer); the
signature; ``exp``/``nbf`` with 30 s of leeway; the issuer; the audience. Each failure has a reason, which goes into the security event.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from typing import Callable

import httpx
import jwt
from jwt.algorithms import RSAAlgorithm

ALLOWED_ALGS = ("RS256",)


class AuthError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Principal:
    subject: str
    username: str
    scopes: frozenset[str]
    roles: frozenset[str]


def http_jwks(uri: str) -> Callable[[], dict]:
    def fetch() -> dict:
        r = httpx.get(uri, timeout=5)
        r.raise_for_status()
        return r.json()
    return fetch


class JwksCache:
    """The issuer's public keys by kid, refreshed on an unknown kid at most every ``min_refresh_s``."""

    RETRY_S = 1.0          # after a failed fetch

    def __init__(self, fetch: Callable[[], dict], min_refresh_s: float = 30.0) -> None:
        self.fetch, self.min_refresh_s = fetch, min_refresh_s
        self.keys: dict[str, object] = {}
        self.next_fetch, self.failed = float("-inf"), False
        self.lock = threading.Lock()

    def _refresh(self) -> None:
        keys = {}
        for k in self.fetch().get("keys", []):
            if k.get("kty") == "RSA" and k.get("use", "sig") == "sig" and "kid" in k:
                keys[k["kid"]] = RSAAlgorithm.from_jwk(json.dumps(k))
        self.keys, self.failed, self.next_fetch = keys, False, time.monotonic() + self.min_refresh_s

    def get(self, kid: str):
        known = self.keys.get(kid)      # without the lock: a known key never waits for a slow issuer
        if known is not None:
            return known
        with self.lock:
            if kid not in self.keys and time.monotonic() >= self.next_fetch:
                try:
                    self._refresh()
                except Exception:       # no answer, or an answer that is not a key set
                    self.failed, self.next_fetch = True, time.monotonic() + self.RETRY_S
            if kid not in self.keys and self.failed:
                raise AuthError("jwks_unavailable")
            return self.keys.get(kid)


class TokenValidator:
    def __init__(self, keys: JwksCache, issuer: str, audience: str, leeway_s: int = 30) -> None:
        self.keys, self.issuer, self.audience, self.leeway_s = keys, issuer, audience, leeway_s

    def validate(self, token: str) -> Principal:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.DecodeError:
            raise AuthError("malformed")
        if header.get("alg") not in ALLOWED_ALGS:
            raise AuthError("alg_not_allowed")
        key = self.keys.get(str(header.get("kid", "")))
        if key is None:
            raise AuthError("unknown_kid")
        try:
            claims = jwt.decode(token, key, algorithms=list(ALLOWED_ALGS), audience=self.audience, issuer=self.issuer,
                                leeway=self.leeway_s, options={"require": ["exp", "iat", "sub", "iss"]})
        except jwt.InvalidSignatureError:
            raise AuthError("bad_signature")
        except jwt.ExpiredSignatureError:
            raise AuthError("expired")
        except jwt.InvalidIssuerError:
            raise AuthError("wrong_issuer")
        except jwt.InvalidAudienceError:
            raise AuthError("wrong_audience")
        except jwt.ImmatureSignatureError:
            raise AuthError("not_yet_valid")
        except jwt.PyJWTError:
            raise AuthError("invalid")
        roles = claims.get("realm_access", {}).get("roles", [])
        return Principal(claims["sub"], claims.get("preferred_username", ""),
                         frozenset(str(claims.get("scope", "")).split()), frozenset(roles))
