"""Change a logger's level at runtime, for a limited time, behind an admin token.

Author: Animesh Kumar Dubey

The usual incident story: someone turns ``payments`` to DEBUG to chase a bug, finds it, and forgets. A week
later DEBUG is 80% of the log bill. ``TemporaryLevels`` records the previous level and an expiry; every
request calls ``expire()``, so a forgotten override reverts by itself.
"""

from __future__ import annotations

import hmac
import logging
import time
from dataclasses import dataclass
from typing import Callable

LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
MAX_TTL_SECONDS = 3600


@dataclass
class Override:
    logger: str
    previous: int
    level: str
    expires_at: float


class TemporaryLevels:
    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self.clock = clock
        self.active: dict[str, Override] = {}

    def set(self, logger: str, level: str, ttl_seconds: float) -> Override:
        level = level.upper()
        if level not in LEVELS:
            raise ValueError(f"unknown level {level!r}")
        if not 0 < ttl_seconds <= MAX_TTL_SECONDS:
            raise ValueError(f"ttl must be between 1 and {MAX_TTL_SECONDS} seconds")
        target = logging.getLogger(logger)
        previous = self.active[logger].previous if logger in self.active else target.level
        override = Override(logger, previous, level, self.clock() + ttl_seconds)
        target.setLevel(level)
        self.active[logger] = override
        return override

    def expire(self) -> list[str]:
        """Revert every override whose time is up; return the loggers that reverted."""
        now, reverted = self.clock(), []
        for name, override in list(self.active.items()):
            if now >= override.expires_at:
                logging.getLogger(name).setLevel(override.previous)
                del self.active[name]
                reverted.append(name)
        return reverted

    def effective(self, logger: str) -> str:
        return logging.getLevelName(logging.getLogger(logger).getEffectiveLevel())


def token_ok(presented: str | None, expected: str | None) -> bool:
    """Constant-time comparison; no token configured means the admin API is off."""
    if not expected or not presented:
        return False
    return hmac.compare_digest(presented.encode(), expected.encode())
