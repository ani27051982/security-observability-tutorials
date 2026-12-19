"""Rotating refresh tokens with reuse detection (one family per login).

Author: Animesh Kumar Dubey

A refresh token is opaque (random, stored hashed) and single use. Using it returns a new one in
the same family. If an already-used token comes back, either the client or a thief holds a copy:
the whole family is revoked and both must log in again (RFC 9700, section 4.14.2).
"""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass
from typing import Callable


class InvalidRefresh(Exception):
    pass


class ReuseDetected(InvalidRefresh):
    pass


@dataclass
class Entry:
    sub: str
    family: str
    exp: float
    used: bool = False


class RefreshTokens:
    def __init__(self, clock: Callable[[], float] = time.time, ttl: int = 14 * 86400) -> None:
        self.clock, self.ttl = clock, ttl
        self.entries: dict[str, Entry] = {}
        self.revoked_families: set[str] = set()

    @staticmethod
    def _h(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def _new(self, sub: str, family: str) -> str:
        token = secrets.token_urlsafe(32)
        self.entries[self._h(token)] = Entry(sub, family, self.clock() + self.ttl)
        return token

    def issue(self, sub: str) -> str:
        return self._new(sub, secrets.token_hex(8))

    def rotate(self, token: str) -> tuple[str, str]:
        """Return (sub, new refresh token); raise on unknown, expired, revoked or reused tokens."""
        entry = self.entries.get(self._h(token))
        if entry is None or entry.family in self.revoked_families or entry.exp <= self.clock():
            raise InvalidRefresh("unknown, expired or revoked refresh token")
        if entry.used:
            self.revoked_families.add(entry.family)
            raise ReuseDetected(f"refresh token reused: family {entry.family} revoked")
        entry.used = True
        return entry.sub, self._new(entry.sub, entry.family)

    def revoke_user(self, sub: str) -> int:
        families = {e.family for e in self.entries.values() if e.sub == sub}
        self.revoked_families |= families
        return len(families)
