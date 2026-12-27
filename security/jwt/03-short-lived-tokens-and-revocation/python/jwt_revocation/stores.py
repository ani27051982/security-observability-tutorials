"""The two server-side lists that make a stateless token revocable, in memory and in Redis.

Author: Animesh Kumar Dubey

* **deny-list by jti**: one entry per revoked token, kept only until that token would have expired
  anyway (TTL = ``exp - now + leeway``), so its size is bounded by
  ``revocations per second x access-token lifetime``;
* **token version per user**: one integer per user; "log out everywhere" increments it and every
  token carrying an older ``ver`` is dead. One key per user, no matter how many tokens.

The in-memory versions are per process: with two replicas a logout on one is invisible to the
other (the integration test shows it). Redis makes them shared.
"""

from __future__ import annotations

import math
import threading
import time
from typing import Callable, Protocol


class DenyList(Protocol):
    def revoke(self, jti: str, exp: float) -> None: ...
    def is_revoked(self, jti: str) -> bool: ...


class Versions(Protocol):
    def current(self, sub: str) -> int: ...
    def bump(self, sub: str) -> int: ...


class MemoryDenyList:
    def __init__(self, clock: Callable[[], float] = time.time, leeway: int = 30) -> None:
        self.clock, self.leeway = clock, leeway
        self.entries: dict[str, float] = {}
        self.peak = 0

    def revoke(self, jti: str, exp: float) -> None:
        if exp + self.leeway > self.clock():  # an already-dead token needs no entry
            self.entries[jti] = exp + self.leeway
            self.peak = max(self.peak, len(self.entries))

    def is_revoked(self, jti: str) -> bool:
        self.purge()
        return jti in self.entries

    def purge(self) -> int:
        now = self.clock()
        dead = [j for j, until in list(self.entries.items()) if until <= now]  # requests on other threads write too
        for j in dead:
            self.entries.pop(j, None)
        return len(dead)

    def size(self) -> int:
        self.purge()
        return len(self.entries)


class MemoryVersions:
    def __init__(self) -> None:
        self.versions: dict[str, int] = {}
        self._lock = threading.Lock()

    def current(self, sub: str) -> int:
        return self.versions.get(sub, 0)

    def bump(self, sub: str) -> int:
        with self._lock:
            self.versions[sub] = self.current(sub) + 1
            return self.versions[sub]


class RedisDenyList:
    """``SET denylist:<jti> 1 EX <ttl> NX``: Redis forgets the entry when the token would expire."""

    def __init__(self, client, clock: Callable[[], float] = time.time, leeway: int = 30,
                 prefix: str = "denylist:") -> None:
        self.client, self.clock, self.leeway, self.prefix = client, clock, leeway, prefix

    def revoke(self, jti: str, exp: float) -> None:
        ttl = math.ceil(exp + self.leeway - self.clock())
        if ttl > 0:
            self.client.set(self.prefix + jti, 1, ex=ttl, nx=True)

    def is_revoked(self, jti: str) -> bool:
        return bool(self.client.exists(self.prefix + jti))


class RedisVersions:
    def __init__(self, client, prefix: str = "tokver:") -> None:
        self.client, self.prefix = client, prefix

    def current(self, sub: str) -> int:
        return int(self.client.get(self.prefix + sub) or 0)

    def bump(self, sub: str) -> int:
        return int(self.client.incr(self.prefix + sub))
