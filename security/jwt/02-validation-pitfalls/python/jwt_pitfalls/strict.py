"""The strict validator: the key decides the algorithm, the kid is only an index, claims are required.

Author: Animesh Kumar Dubey

Rules (each one is the fix for an attack in ``attacks.py``):

* a fixed table ``kid -> (alg, key)``; an unknown or malformed kid is rejected before any lookup;
* the header's ``alg`` must equal the key's algorithm, and PyJWT is called with exactly that one
  algorithm, so ``none`` and HS256-with-a-public-key are impossible;
* ``exp``, ``iat``, ``iss``, ``aud`` and ``sub`` are required; issuer and audience must match;
* time checks use one bounded leeway (30 s) on an injectable clock; tokens issued in the future
  beyond the leeway and tokens that live longer than ``max_lifetime`` are rejected;
* ``crit`` headers are not understood, so they are rejected (RFC 7515 section 4.1.11).
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Callable

import jwt

KID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class Rejected(Exception):
    pass


@dataclass(frozen=True)
class TrustedKey:
    kid: str
    alg: str
    key: Any


class StrictValidator:
    def __init__(self, keys: list[TrustedKey], issuer: str, audience: str, leeway: int = 30,
                 max_lifetime: int = 3600, clock: Callable[[], float] = time.time) -> None:
        if leeway > 300:
            raise ValueError("a leeway above 5 minutes hides clock problems and extends every token's life")
        self.keys = {k.kid: k for k in keys}
        self.issuer, self.audience, self.leeway, self.max_lifetime, self.clock = (
            issuer, audience, leeway, max_lifetime, clock)

    def validate(self, token: str) -> dict:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as e:
            raise Rejected(f"malformed: {e}") from e
        kid = header.get("kid")
        if not isinstance(kid, str) or not KID.fullmatch(kid):
            raise Rejected("missing or malformed kid")
        key = self.keys.get(kid)
        if key is None:
            raise Rejected("unknown kid")
        if header.get("alg") != key.alg:
            raise Rejected(f"alg {header.get('alg')!r} does not match key {kid} ({key.alg})")
        if "crit" in header:
            raise Rejected("unsupported critical header")
        try:
            claims = jwt.decode(token, key.key, algorithms=[key.alg], issuer=self.issuer, audience=self.audience,
                                options={"require": ["exp", "iat", "iss", "aud", "sub"], "verify_exp": False,
                                         "verify_iat": False, "verify_nbf": False})
        except jwt.InvalidTokenError as e:
            raise Rejected(f"{type(e).__name__}: {e}") from e
        self._check_times(claims)
        return claims

    def _check_times(self, claims: dict) -> None:
        now = self.clock()
        exp, iat, nbf = claims["exp"], claims["iat"], claims.get("nbf")
        if not all(isinstance(v, (int, float)) for v in (exp, iat)) or (nbf is not None and not isinstance(nbf, (int, float))):
            raise Rejected("time claims must be numbers")
        if exp + self.leeway <= now:
            raise Rejected("expired")
        if iat - self.leeway > now or (nbf is not None and nbf - self.leeway > now):
            raise Rejected("issued in the future (clock skew beyond the leeway)")
        if exp - iat > self.max_lifetime:
            raise Rejected("lifetime longer than allowed")
