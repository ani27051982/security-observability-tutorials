"""The lab: one RSA key pair, a key directory next to a public directory, a key database.

Author: Animesh Kumar Dubey

Everything is generated when the lab starts; nothing secret is stored in the repository.
"""

from __future__ import annotations

import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .keystores import FileKeyStore, SqlKeyStore, create_key_db
from .naive import NaiveValidator
from .strict import StrictValidator, TrustedKey

ISSUER, AUDIENCE = "https://issuer.lab.test", "orders-api"
ROBOTS = b"User-agent: *\nDisallow:\n"


@dataclass
class Lab:
    clock: Callable[[], float] = time.time
    root: Path = field(default_factory=lambda: Path(tempfile.mkdtemp(prefix="jwt-pitfalls-")))

    def __post_init__(self) -> None:
        self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_pem = self.private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        (self.root / "keys").mkdir(parents=True, exist_ok=True)
        (self.root / "public").mkdir(parents=True, exist_ok=True)
        (self.root / "keys" / "rsa-1").write_bytes(self.public_pem)
        (self.root / "public" / "robots.txt").write_bytes(ROBOTS)
        self.db = create_key_db(self.public_pem)
        self.naive_sql = NaiveValidator(SqlKeyStore(self.db).lookup)
        self.naive_files = NaiveValidator(FileKeyStore(self.root / "keys").lookup)
        self.strict = StrictValidator([TrustedKey("rsa-1", "RS256", self.private.public_key())], ISSUER, AUDIENCE,
                                      clock=self.clock)

    def issue(self, sub: str, ttl: int = 300, aud: str = AUDIENCE, iss: str = ISSUER, skew: int = 0,
              omit: tuple[str, ...] = (), **extra) -> str:
        """A legitimately signed RS256 token; ``skew`` simulates an issuer whose clock is ahead."""
        now = int(self.clock()) + skew
        claims = {"iss": iss, "aud": aud, "sub": sub, "iat": now, "exp": now + ttl, **extra}
        for name in omit:
            claims.pop(name, None)
        return jwt.encode(claims, self.private, algorithm="RS256", headers={"kid": "rsa-1"})
