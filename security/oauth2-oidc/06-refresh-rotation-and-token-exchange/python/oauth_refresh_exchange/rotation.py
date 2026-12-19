"""Refresh-token rotation with reuse detection (RFC 9700 section 4.14.2), as an authorization server does it.

Author: Animesh Kumar Dubey

Every refresh returns a new refresh token and retires the old one. All tokens descending from one
login form a **family**. If a retired token is presented again, two parties hold the family (the
real client and someone who copied a token), and the server cannot tell which one is which: it
revokes the whole family, so the thief's copy and the real client's newest token both stop
working, and the user signs in again.

``grace_s`` (default 0) is the trade-off some providers offer: a retired token used again within a
few seconds returns the successor already issued, instead of revoking. It forgives two browser tabs
refreshing at once; it also forgives a thief who is that fast.

Tokens are 256-bit random strings. Only their SHA-256 is stored, so a copy of the store is not a
copy of the tokens.
"""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass, field


class InvalidGrant(Exception):
    """RFC 6749 ``invalid_grant``; the message is the description returned to the client."""


class ReuseDetected(InvalidGrant):
    def __init__(self, family: str):
        super().__init__("refresh token reused: every token of this login is revoked")
        self.family = family


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class Record:
    family: str
    sub: str
    client_id: str
    scope: str
    created: float
    used_at: float | None = None
    successor: str | None = None  # the plaintext successor, kept only for the grace window


@dataclass
class Family:
    sub: str
    created: float
    revoked: bool = False
    tokens: list[str] = field(default_factory=list)  # hashes, oldest first


class RefreshTokenStore:
    def __init__(self, clock=time.time, idle_s: float = 1800, absolute_s: float = 36000, grace_s: float = 0):
        self.clock, self.idle_s, self.absolute_s, self.grace_s = clock, idle_s, absolute_s, grace_s
        self.records: dict[str, Record] = {}
        self.families: dict[str, Family] = {}
        self.events: list[str] = []

    def _new(self, family: str, sub: str, client_id: str, scope: str) -> str:
        token = secrets.token_urlsafe(32)
        self.records[_h(token)] = Record(family, sub, client_id, scope, self.clock())
        self.families[family].tokens.append(_h(token))
        return token

    def issue(self, sub: str, client_id: str, scope: str) -> str:
        """A new login: a new family and its first refresh token."""
        family = secrets.token_hex(8)
        self.families[family] = Family(sub, self.clock())
        self.events.append("issue")
        return self._new(family, sub, client_id, scope)

    def revoke_family(self, family: str) -> None:
        self.families[family].revoked = True

    def rotate(self, token: str, client_id: str) -> tuple[str, Record]:
        """Spend ``token``; return its successor and the grant it carries."""
        rec = self.records.get(_h(token))
        now = self.clock()
        if rec is None:
            raise InvalidGrant("unknown refresh token")
        if rec.client_id != client_id:
            raise InvalidGrant("refresh token was issued to another client")
        fam = self.families[rec.family]
        if fam.revoked:
            raise InvalidGrant("refresh token revoked")
        if rec.used_at is not None:
            if self.grace_s and now - rec.used_at <= self.grace_s and rec.successor:
                self.events.append("grace")
                return rec.successor, rec
            self.revoke_family(rec.family)
            self.events.append("reuse")
            raise ReuseDetected(rec.family)
        if now - rec.created > self.idle_s:
            raise InvalidGrant("refresh token expired (idle)")
        if now - fam.created > self.absolute_s:
            raise InvalidGrant("refresh token expired (absolute lifetime of the login)")
        rec.used_at = now
        successor = self._new(rec.family, rec.sub, rec.client_id, rec.scope)
        rec.successor = successor if self.grace_s else None
        self.events.append("rotate")
        return successor, rec
