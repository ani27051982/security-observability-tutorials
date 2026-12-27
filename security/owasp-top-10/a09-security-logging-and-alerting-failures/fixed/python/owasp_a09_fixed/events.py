"""Security events: one JSON object per line, a fixed vocabulary, counters for Prometheus, a detector.

Author: Animesh Kumar Dubey

Event names follow the OWASP Logging Vocabulary Cheat Sheet (``authn_login_fail``,
``authn_login_success``, ``authn_login_successafterfail``, ``authz_fail``, ``user_deleted``, ``sys_crash``) plus
one detector event, ``authn_brute_force_suspected``. Every field an attacker controls goes through
``json.dumps`` (so ``\\r`` and ``\\n`` become the two characters ``\\n``), is cut to 128 characters,
and nothing secret (passwords, tokens) is ever a field.

Nothing here grows with what an attacker types: failures are counted only for accounts that exist,
and memory keeps the latest 1,000 lines (the log file or the console has them all).
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import threading
import time
import uuid
from collections import defaultdict, deque
from typing import Callable

from prometheus_client import CollectorRegistry, Counter

EVENTS = ("authn_login_fail", "authn_login_success", "authn_login_successafterfail", "authz_fail",
          "user_deleted", "sys_crash", "authn_brute_force_suspected")
LEVELS = {"authn_login_fail": "WARN", "authz_fail": "WARN", "sys_crash": "ERROR", "authn_brute_force_suspected": "CRITICAL"}
MAX_FIELD = 128
BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW = 10, 60.0
KEEP_LINES = 1_000


def clean(value: object) -> object:
    if isinstance(value, str) and len(value) > MAX_FIELD:
        return value[:MAX_FIELD] + "...(truncated)"
    return value


class Recent(logging.Handler):
    """The latest lines in memory, for the tests and a quick look; older ones are only in the log."""

    def __init__(self) -> None:
        super().__init__()
        self.kept: deque[str] = deque(maxlen=KEEP_LINES)

    def emit(self, record: logging.LogRecord) -> None:
        self.kept.append(self.format(record) + "\n")

    def getvalue(self) -> str:
        return "".join(self.kept)


class SecurityLog:
    def __init__(self, service: str, log_file: str | None = None, clock: Callable[[], float] = time.time):
        self.service, self.clock = service, clock
        self.buffer = Recent()
        self.logger = logging.getLogger(f"a09.fixed.{uuid.uuid4().hex}")
        self.logger.propagate = False
        self.logger.setLevel(logging.INFO)
        self.logger.addHandler(self.buffer)
        self.logger.addHandler(logging.FileHandler(log_file) if log_file else logging.StreamHandler())
        self.registry = CollectorRegistry()
        self.counter = Counter("security_events", "Security events by type", ["event"], registry=self.registry)
        for name in EVENTS:
            self.counter.labels(name)  # every series exists at 0, so increase() works from the first event
        self.failures: dict[str, deque] = defaultdict(deque)
        self.counting = threading.Lock()  # FastAPI runs the login in threads: append and compare in one step

    def emit(self, event: str, request_id: str, **fields: object) -> dict:
        record = {
            "ts": dt.datetime.fromtimestamp(self.clock(), dt.timezone.utc).isoformat(timespec="milliseconds"),
            "level": LEVELS.get(event, "INFO"),
            "service": self.service,
            "event": event,
            "request_id": request_id,
            **{k: clean(v) for k, v in fields.items()},
        }
        self.logger.info(json.dumps(record, ensure_ascii=True, sort_keys=False))
        self.counter.labels(event).inc()
        return record

    def login_failed(self, request_id: str, user: str, source_ip: str, known: bool) -> None:
        """``known``: the account exists. A made-up name is an event too, but it gets no counter."""
        self.emit("authn_login_fail", request_id, user=user, source_ip=source_ip)
        if not known:
            return
        with self.counting:
            window = self.failures[user]
            window.append(self.clock())
            while window and window[0] <= self.clock() - BRUTE_FORCE_WINDOW:
                window.popleft()
            reached = len(window) == BRUTE_FORCE_THRESHOLD  # exactly once per burst, not once per further failure
        if reached:
            self.emit("authn_brute_force_suspected", request_id, user=user, source_ip=source_ip,
                      failures=BRUTE_FORCE_THRESHOLD, window_seconds=int(BRUTE_FORCE_WINDOW))

    def forget(self, user: str) -> None:
        with self.counting:
            self.failures.pop(user, None)

    def login_succeeded(self, request_id: str, user: str, source_ip: str) -> None:
        with self.counting:
            recent = self.failures.pop(user, deque())
        event = "authn_login_successafterfail" if recent else "authn_login_success"
        extra = {"previous_failures": len(recent)} if recent else {}
        self.emit(event, request_id, user=user, source_ip=source_ip, **extra)

    def lines(self) -> list[dict]:
        return [json.loads(line) for line in self.buffer.getvalue().splitlines()]
