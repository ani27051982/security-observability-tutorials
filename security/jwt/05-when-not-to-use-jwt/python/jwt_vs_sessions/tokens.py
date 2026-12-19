"""A self-contained JWT: everything the API needs is in the token, nothing is looked up.

Author: Animesh Kumar Dubey

"Logout" can only make the client forget the token; a copy keeps working until ``exp``. A role
change is visible only in the next token. Those are the properties, not bugs.
"""

from __future__ import annotations

import time
from typing import Callable

import jwt
from cryptography.hazmat.primitives.asymmetric import ec


class JwtAuth:
    def __init__(self, clock: Callable[[], float] = time.time, ttl: int = 900, alg: str = "ES256", key=None) -> None:
        self.clock, self.ttl, self.alg = clock, ttl, alg
        self.key = key or ec.generate_private_key(ec.SECP256R1())

    def issue(self, sub: str, claims: dict | None = None) -> str:
        now = int(self.clock())
        body = {"iss": "https://issuer.lab.test", "aud": "lab-api", "sub": sub, "iat": now, "exp": now + self.ttl,
                **(claims or {})}
        return jwt.encode(body, self.key, algorithm=self.alg)

    def verify(self, token: str) -> dict:
        claims = jwt.decode(token, self.key.public_key(), algorithms=[self.alg], audience="lab-api",
                            options={"verify_exp": False, "verify_iat": False, "verify_nbf": False})
        if claims["exp"] <= self.clock():
            raise jwt.ExpiredSignatureError("token has expired")
        return claims
