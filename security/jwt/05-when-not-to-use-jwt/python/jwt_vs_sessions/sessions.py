"""An opaque server session: 256 random bits in an HttpOnly cookie, the state on the server.

Author: Animesh Kumar Dubey

Revocation is a delete. Changing a user's roles takes effect on their next request. The price is
one store lookup per request and a store every replica can reach.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Callable


@dataclass
class Session:
    sub: str
    data: dict
    created: float
    last_seen: float


class SessionStore:
    def __init__(self, clock: Callable[[], float] = time.time, idle_timeout: int = 1800,
                 absolute_timeout: int = 8 * 3600) -> None:
        self.clock, self.idle, self.absolute = clock, idle_timeout, absolute_timeout
        self.sessions: dict[str, Session] = {}
        self.lookups = 0

    def create(self, sub: str, data: dict | None = None) -> str:
        sid = secrets.token_urlsafe(32)  # 256 bits, 43 characters
        now = self.clock()
        self.sessions[sid] = Session(sub, data or {}, now, now)
        return sid

    def get(self, sid: str) -> Session | None:
        self.lookups += 1
        s = self.sessions.get(sid)
        now = self.clock()
        if s is None:
            return None
        if now - s.last_seen > self.idle or now - s.created > self.absolute:
            self.sessions.pop(sid, None)  # another request may have deleted it already
            return None
        s.last_seen = now
        return s

    def revoke(self, sid: str) -> bool:
        return self.sessions.pop(sid, None) is not None

    def revoke_user(self, sub: str) -> int:
        doomed = [sid for sid, s in list(self.sessions.items()) if s.sub == sub]  # logins go on meanwhile
        return sum(self.revoke(sid) for sid in doomed)
