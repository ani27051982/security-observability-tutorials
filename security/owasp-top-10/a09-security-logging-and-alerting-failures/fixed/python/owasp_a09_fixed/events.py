"""Security events: one JSON object per line, a fixed vocabulary, counters for Prometheus, a detector.

Author: Animesh Kumar Dubey

Event names follow the OWASP Logging Vocabulary Cheat Sheet (``authn_login_fail``,
``authn_login_success``, ``authn_login_successafterfail``, ``authz_fail``, ``user_deleted``, ``sys_crash``) plus
one detector event, ``authn_brute_force_suspected``. Every field an attacker controls goes through
``json.dumps`` (so ``\\r`` and ``\\n`` become the two characters ``\\n``), is cut to 128 characters,
and nothing secret (passwords, tokens) is ever a field.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import logging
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


def clean(value: object) -> object:
    if isinstance(value, str) and len(value) > MAX_FIELD:
        return value[:MAX_FIELD] + "...(truncated)"
    return value


class SecurityLog:
    def __init__(self, service: str, log_file: str | None = None, clock: Callable[[], float] = time.time):
        self.service, self.clock = service, clock
        self.buffer = io.StringIO()
        self.logger = logging.getLogger(f"a09.fixed.{uuid.uuid4().hex}")
        self.logger.propagate = False
        self.logger.setLevel(logging.INFO)
        self.logger.addHandler(logging.StreamHandler(self.buffer))
        if log_file:
            self.logger.addHandler(logging.FileHandler(log_file))
        self.registry = CollectorRegistry()
        self.counter = Counter("security_events", "Security events by type", ["event"], registry=self.registry)
        for name in EVENTS:
            self.counter.labels(name)  # every series exists at 0, so increase() works from the first event
        self.failures: dict[str, deque] = defaultdict(deque)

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

    def login_failed(self, request_id: str, user: str, source_ip: str) -> None:
        self.emit("authn_login_fail", request_id, user=user, source_ip=source_ip)
        window = self.failures[user]
        window.append(self.clock())
        while window and window[0] <= self.clock() - BRUTE_FORCE_WINDOW:
            window.popleft()
        if len(window) == BRUTE_FORCE_THRESHOLD:  # exactly once per burst, not once per further failure
            self.emit("authn_brute_force_suspected", request_id, user=user, source_ip=source_ip,
                      failures=len(window), window_seconds=int(BRUTE_FORCE_WINDOW))

    def login_succeeded(self, request_id: str, user: str, source_ip: str) -> None:
        recent = self.failures.pop(user, deque())
        event = "authn_login_successafterfail" if recent else "authn_login_success"
        extra = {"previous_failures": len(recent)} if recent else {}
        self.emit(event, request_id, user=user, source_ip=source_ip, **extra)

    def lines(self) -> list[dict]:
        return [json.loads(line) for line in self.buffer.getvalue().splitlines()]
