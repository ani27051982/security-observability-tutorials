"""Abuse guard (too many failures from one client or user -> 429) and injection signatures.

Author: Animesh Kumar Dubey

The guard counts failures, not requests: bad tokens per client IP, and lookups of other users'
orders per user (enumeration). Signatures do not defend anything (validation and parameterised
queries do); they only label a rejected input as an injection attempt in the security event.
"""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict, deque

SIGNATURES = {
    "sql": re.compile(r"('|--|;|/\*|\b(or|and)\b\s+\S+\s*=\s*\S+|\bunion\b\s+\bselect\b|\bdrop\b\s+\btable\b)", re.I),
    "xss": re.compile(r"<\s*script|javascript:|on(error|load)\s*=", re.I),
    "jndi": re.compile(r"\$\{\s*jndi:", re.I),
    "log_forging": re.compile(r"[\r\n]"),
    "path_traversal": re.compile(r"\.\./|%2e%2e%2f", re.I),
}


def injection_signatures(*values: object) -> list[str]:
    """Names of the signatures any of the values match, sorted."""
    found = set()
    for v in values:
        if isinstance(v, str):
            found.update(name for name, rx in SIGNATURES.items() if rx.search(v))
    return sorted(found)


class AbuseGuard:
    def __init__(self, max_failures: int, window_s: float, lock_s: float, clock=time.monotonic) -> None:
        self.max_failures, self.window_s, self.lock_s, self.clock = max_failures, window_s, lock_s, clock
        self.failures: dict[str, deque] = defaultdict(deque)
        self.locked_until: dict[str, float] = {}
        self.lock = threading.Lock()

    def locked(self, key: str) -> bool:
        with self.lock:
            return self.locked_until.get(key, float("-inf")) > self.clock()

    def fail(self, key: str) -> bool:
        """Record one failure; True when this failure locks the key."""
        now = self.clock()
        with self.lock:
            q = self.failures[key]
            q.append(now)
            while q and q[0] <= now - self.window_s:
                q.popleft()
            if len(q) >= self.max_failures:
                self.locked_until[key] = now + self.lock_s
                q.clear()
                return True
            return False
