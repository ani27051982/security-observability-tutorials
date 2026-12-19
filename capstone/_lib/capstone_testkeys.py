"""Test helper: an in-memory OIDC issuer with an RSA key generated at test time.

Author: Animesh Kumar Dubey

Mints tokens the way Keycloak does (``sub``, ``scope``, ``realm_access.roles``, ``aud``), so unit
tests exercise the real validator without a Keycloak. Nothing here is a fixed secret.
"""

from __future__ import annotations

import json
import time
import uuid

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

ISSUER = "http://issuer.test/realms/orders"
AUDIENCE = "orders-api"


class Issuer:
    def __init__(self, kid: str = "test-key-1") -> None:
        self.kid = kid
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.subjects: dict[str, str] = {}

    @property
    def private_pem(self) -> bytes:
        return self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption())

    @property
    def public_pem(self) -> bytes:
        return self.key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)

    def jwks(self) -> dict:
        jwk = json.loads(RSAAlgorithm.to_jwk(self.key.public_key()))
        return {"keys": [{**jwk, "kid": self.kid, "use": "sig", "alg": "RS256"}]}

    def subject(self, username: str) -> str:
        return self.subjects.setdefault(username, str(uuid.uuid5(uuid.NAMESPACE_URL, username)))

    def token(self, username: str = "alice", scope: str = "openid orders:read orders:write", roles=(),
              lifetime: int = 300, **claims) -> str:
        now = int(time.time())
        body = {"iss": ISSUER, "aud": AUDIENCE, "sub": self.subject(username), "preferred_username": username,
                "iat": now, "exp": now + lifetime, "scope": scope, "realm_access": {"roles": list(roles)}, **claims}
        return jwt.encode(body, self.private_pem, algorithm="RS256", headers={"kid": self.kid})
