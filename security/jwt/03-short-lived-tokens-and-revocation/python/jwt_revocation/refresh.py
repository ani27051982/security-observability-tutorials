"""Rotating refresh tokens with reuse detection (one family per login).

Author: Animesh Kumar Dubey

A refresh token is opaque (random, stored hashed) and single use. Using it returns a new one in
the same family. If an already-used token comes back, either the client or a thief holds a copy:
the whole family is revoked and both must log in again (RFC 9700, section 4.14.2).

The tokens live in this process: a refresh token works on the replica that issued it. With
``versions`` a family also ends when the user's token version moves, so a logout everywhere on
another replica reaches it.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable

from .stores import Versions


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
    ver: int = 0


class RefreshTokens:
    def __init__(self, clock: Callable[[], float] = time.time, ttl: int = 14 * 86400,
                 versions: Versions | None = None) -> None:
        self.clock, self.ttl, self.versions = clock, ttl, versions
        self._lock = threading.Lock()  # looking at ``used`` and setting it is one step, or two requests both win
        self.entries: dict[str, Entry] = {}
        self.revoked_families: set[str] = set()

    @staticmethod
    def _h(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def _version(self, sub: str) -> int:
        return self.versions.current(sub) if self.versions else 0

    def _new(self, sub: str, family: str, ver: int) -> str:
        token = secrets.token_urlsafe(32)
        self.entries[self._h(token)] = Entry(sub, family, self.clock() + self.ttl, ver=ver)
        return token

    def issue(self, sub: str) -> str:
        ver = self._version(sub)  # may be a call to Redis: not under the lock
        with self._lock:
            return self._new(sub, secrets.token_hex(8), ver)

    def rotate(self, token: str) -> tuple[str, str]:
        """Return (sub, new refresh token); raise on unknown, expired, revoked or reused tokens."""
        entry = self.check(token)
        with self._lock:
            if entry.used:
                self.revoked_families.add(entry.family)
                raise ReuseDetected(f"refresh token reused: family {entry.family} revoked")
            entry.used = True
            return entry.sub, self._new(entry.sub, entry.family, entry.ver)

    def check(self, token: str) -> Entry:
        """The entry of a token whose family is alive; raise ``InvalidRefresh`` otherwise."""
        entry = self.entries.get(self._h(token))
        if (entry is None or entry.family in self.revoked_families or entry.exp <= self.clock()
                or entry.ver != self._version(entry.sub)):
            raise InvalidRefresh("unknown, expired or revoked refresh token")
        return entry

    def revoke(self, token: str) -> bool:
        """Log out one device: end the family this token belongs to. False for a token we do not know."""
        with self._lock:
            entry = self.entries.get(self._h(token))
            if entry is None:
                return False
            self.revoked_families.add(entry.family)
            return True

    def revoke_user(self, sub: str) -> int:
        with self._lock:
            families = {e.family for e in self.entries.values() if e.sub == sub}
            self.revoked_families |= families
            return len(families)
