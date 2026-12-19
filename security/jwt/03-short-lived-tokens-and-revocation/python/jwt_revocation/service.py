"""Issue and verify short-lived access tokens with optional deny-list and version checks.

Author: Animesh Kumar Dubey

Every check is a trade: ``check_denylist`` and ``check_versions`` each cost one store lookup per
request (counted in ``lookups``) and buy immediate revocation. Without them a stolen token works
until ``exp``; that window is the access-token lifetime.
"""

from __future__ import annotations

import time
import uuid
from typing import Any, Callable

import jwt

from .stores import DenyList, Versions


class Revoked(jwt.InvalidTokenError):
    pass


class TokenService:
    def __init__(self, signing_key: Any, verify_key: Any, denylist: DenyList, versions: Versions,
                 clock: Callable[[], float] = time.time, access_ttl: int = 300, leeway: int = 30,
                 check_denylist: bool = True, check_versions: bool = True, alg: str = "ES256",
                 issuer: str = "https://issuer.lab.test", audience: str = "lab-api") -> None:
        self.signing_key, self.verify_key, self.alg = signing_key, verify_key, alg
        self.denylist, self.versions, self.clock = denylist, versions, clock
        self.access_ttl, self.leeway = access_ttl, leeway
        self.check_denylist, self.check_versions = check_denylist, check_versions
        self.issuer, self.audience = issuer, audience
        self.lookups = 0

    def issue(self, sub: str) -> str:
        now = int(self.clock())
        claims = {"iss": self.issuer, "aud": self.audience, "sub": sub, "iat": now, "exp": now + self.access_ttl,
                  "jti": uuid.uuid4().hex, "ver": self.versions.current(sub)}
        return jwt.encode(claims, self.signing_key, algorithm=self.alg)

    def decode(self, token: str) -> dict:
        """Signature and claims only (no store lookups): what a purely stateless API does."""
        claims = jwt.decode(token, self.verify_key, algorithms=[self.alg], audience=self.audience, issuer=self.issuer,
                            options={"require": ["exp", "iat", "sub", "jti", "ver"], "verify_exp": False,
                                     "verify_iat": False})
        if claims["exp"] + self.leeway <= self.clock():
            raise jwt.ExpiredSignatureError("token has expired")
        return claims

    def verify(self, token: str) -> dict:
        claims = self.decode(token)
        if self.check_denylist:
            self.lookups += 1
            if self.denylist.is_revoked(claims["jti"]):
                raise Revoked("token was revoked (jti on the deny-list)")
        if self.check_versions:
            self.lookups += 1
            if claims["ver"] != self.versions.current(claims["sub"]):
                raise Revoked("token version is outdated (logged out everywhere)")
        return claims

    def revoke(self, token: str) -> dict:
        """Log out this token: deny its jti until it would have expired."""
        claims = self.decode(token)
        self.denylist.revoke(claims["jti"], claims["exp"])
        return claims

    def revoke_all(self, sub: str) -> int:
        """Log out every session of a user (password change, stolen laptop): one increment."""
        return self.versions.bump(sub)
