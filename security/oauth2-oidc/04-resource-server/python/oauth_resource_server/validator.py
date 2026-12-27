"""Validate a JWT access token: signature from the JWKS, then issuer, audience, time, type and scope.

Author: Animesh Kumar Dubey

The order matters: nothing in the token is believed before the signature checks out, and the
algorithm comes from our configuration, never from the token's header (``alg: none`` and the
RS256-to-HS256 confusion both rely on a verifier that reads ``alg`` from the token).

``PyJWKClient`` fetches the JWKS once, caches it (``lifespan``), and refetches when a token
names a ``kid`` it does not know (the issuer rotated its keys), at most once per
``cooldown_duration`` seconds, so a flood of tokens with random ``kid`` values cannot turn every
request into a call to the identity provider. ``Jwks`` adds what happens when that provider is down:
the last keys stay good for ``jwks_outage_s`` more, and a failed fetch waits for the cooldown as well.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import jwt

ALGORITHMS = ["RS256"]


class InvalidToken(Exception):
    """401: the token is not one we accept. ``str(e)`` is safe to return to the caller."""


class InsufficientScope(Exception):
    """403: a valid token without the scope this endpoint needs."""

    def __init__(self, needed: str):
        super().__init__(f"needs scope {needed}")
        self.needed = needed


@dataclass
class Settings:
    issuer: str
    audience: str
    jwks_url: str
    leeway_s: int = 30
    jwks_lifespan_s: int = 300
    refetch_cooldown_s: int = 30
    jwks_outage_s: int = 3600


class Jwks(jwt.PyJWKClient):
    def __init__(self, s: Settings):
        super().__init__(s.jwks_url, cache_jwk_set=True, lifespan=s.jwks_lifespan_s,
                         cooldown_duration=s.refetch_cooldown_s, timeout=5)
        self.good_until, self.last_good = 0.0, None
        self.keep_s = s.jwks_lifespan_s + s.jwks_outage_s
        self.failed_at, self.error = float("-inf"), None

    def fetch_data(self):
        now = time.monotonic()
        if now - self.failed_at >= self.cooldown_duration:
            try:
                self.last_good = super().fetch_data()
                self.good_until = now + self.keep_s
                return self.last_good
            except (jwt.PyJWKClientError, jwt.PyJWKSetError, OSError, ValueError) as e:
                # unreachable, broken off, no JSON (ValueError), or no key in it
                self.failed_at, self.error = now, e
        if now >= self.good_until:
            raise jwt.PyJWKClientConnectionError("no usable JWKS") from self.error
        return self.last_good


class TokenValidator:
    def __init__(self, s: Settings, clock=time.time):
        self.s = s
        self.clock = clock
        self.jwks = Jwks(s)

    def validate(self, token: str) -> dict:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as e:  # DecodeError, or a kid that is no string
            raise InvalidToken("malformed token") from e
        if header.get("alg") not in ALGORITHMS:
            raise InvalidToken(f"algorithm {header.get('alg')} not accepted")
        try:
            key = self.jwks.get_signing_key(header.get("kid", ""))
        except jwt.PyJWKClientConnectionError as e:
            raise InvalidToken("cannot reach the issuer's JWKS") from e
        except jwt.PyJWKClientError as e:
            raise InvalidToken("unknown signing key") from e
        try:
            claims = jwt.decode(token, key.key, algorithms=ALGORITHMS, audience=self.s.audience,
                                issuer=self.s.issuer, leeway=self.s.leeway_s,
                                options={"require": ["exp", "iat", "iss", "sub", "aud"]})
        except jwt.ExpiredSignatureError as e:
            raise InvalidToken("token expired") from e
        except jwt.InvalidAudienceError as e:
            raise InvalidToken("token is for another audience") from e
        except jwt.InvalidIssuerError as e:
            raise InvalidToken("token from another issuer") from e
        except jwt.ImmatureSignatureError as e:
            raise InvalidToken("token not valid yet") from e
        except jwt.InvalidTokenError as e:
            raise InvalidToken(f"invalid token: {e}") from e
        # An ID token is for the client that logged in, not for APIs (Keycloak marks it typ=ID).
        if claims.get("typ", "Bearer") not in ("Bearer", "at+jwt") or header.get("typ") == "id_token+jwt":
            raise InvalidToken("not an access token")
        return claims


def scopes_of(claims: dict) -> set[str]:
    """OAuth puts scopes in one space-separated ``scope`` claim (RFC 9068); some issuers use ``scp``."""
    raw = claims.get("scope", claims.get("scp", ""))
    return set(raw.split()) if isinstance(raw, str) else set(raw)


def require_scope(claims: dict, needed: str) -> None:
    if needed not in scopes_of(claims):
        raise InsufficientScope(needed)
