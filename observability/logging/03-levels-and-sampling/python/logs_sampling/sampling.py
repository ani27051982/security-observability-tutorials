"""Four ways to write fewer log lines, and what each one costs you.

Author: Animesh Kumar Dubey

* ``keep_trace``: a deterministic decision per trace id, identical in Python and Java, so every service
  keeps or drops the same requests (whole requests, never a random half of their lines).
* ``RateLimitFilter``: at most N lines per second per event name; the next line that gets through says how
  many were suppressed, so the volume is still visible.
* ``RequestBufferHandler``: buffers a request's lines and decides at the end of the request: errors and slow
  requests are always written in full, the rest are sampled by ``keep_trace``.
* Per-line random sampling, the tempting shortcut, is ``RandomLineFilter`` in app.py, for the cost table only: it
  keeps 10% of the lines and almost never a whole request.
"""

from __future__ import annotations

import contextlib
import contextvars
import logging
import time
from dataclasses import dataclass, field
from typing import Callable, Iterator

RANDOMNESS_BITS = 56  # W3C trace context level 2: the rightmost 7 bytes of the trace id are random


def keep_trace(trace_id: str, rate: float) -> bool:
    """Keep if the trace id's random part is below ``rate`` of its range. Same answer in every language."""
    if rate >= 1.0:
        return True
    if rate <= 0.0:
        return False
    randomness = int(trace_id[-14:], 16)  # 56 bits
    return randomness < int(rate * (1 << RANDOMNESS_BITS))


def event_name(record: logging.LogRecord) -> str:
    """structlog passes the event dict as ``record.msg``; a plain logger passes the format string."""
    return str(record.msg.get("event")) if isinstance(record.msg, dict) else str(record.msg)


class RateLimitFilter(logging.Filter):
    """Token bucket per (logger, event): ``per_second`` lines, bursts up to ``burst``. WARNING and above pass.

    Only the events named in ``events`` are limited (``None``: all). Limit the noisy ones; a limit on
    ``request.received`` at 1,000 requests per second would delete the context of almost every request.
    """

    def __init__(self, per_second: float, burst: int | None = None, clock: Callable[[], float] = time.monotonic,
                 events: set[str] | None = None):
        super().__init__()
        self.rate, self.burst, self.clock, self.events = per_second, burst or int(per_second), clock, events
        self.buckets: dict[tuple[str, str], list[float]] = {}  # key -> [tokens, last refill time]
        self.suppressed: dict[tuple[str, str], int] = {}

    def filter(self, record: logging.LogRecord) -> bool:
        if record.levelno >= logging.WARNING or (self.events is not None and event_name(record) not in self.events):
            return True
        key = (record.name, event_name(record))
        now = self.clock()
        tokens, last = self.buckets.get(key, [float(self.burst), now])
        tokens = min(float(self.burst), tokens + (now - last) * self.rate)
        if tokens < 1.0:
            self.buckets[key] = [tokens, now]
            self.suppressed[key] = self.suppressed.get(key, 0) + 1
            return False
        self.buckets[key] = [tokens - 1.0, now]
        dropped = self.suppressed.pop(key, 0)
        if dropped and isinstance(record.msg, dict):
            record.msg["suppressed"] = dropped  # the volume stays visible: "...and 97 more like this"
        return True


@dataclass
class RequestBuffer:
    trace_id: str
    records: list[logging.LogRecord] = field(default_factory=list)
    errored: bool = False
    holding: bool = True  # False once written out early, or once the request has ended: nothing would read the buffer


_current: contextvars.ContextVar[RequestBuffer | None] = contextvars.ContextVar("log_request_buffer", default=None)


class RequestBufferHandler(logging.Handler):
    """Holds a request's records until the request ends, then writes all of them or none.

    Outside a request scope, records go straight to ``target``, and so does a line that a background task writes after
    its request ended. ``max_records`` caps memory per request: past it the buffer is written out and the request
    continues unbuffered. A request that ends with an exception counts as failed, whether or not it logged an error.
    """

    def __init__(self, target: logging.Handler, rate: float, slow_seconds: float = 1.0, max_records: int = 200):
        super().__init__()
        self.target, self.rate, self.slow_seconds, self.max_records = target, rate, slow_seconds, max_records

    def emit(self, record: logging.LogRecord) -> None:
        buf = _current.get()
        if buf is None or not buf.holding:
            self.target.handle(record)
            return
        buf.errored = buf.errored or record.levelno >= logging.ERROR
        buf.records.append(record)
        if len(buf.records) >= self.max_records:
            self._flush(buf)

    def _flush(self, buf: RequestBuffer) -> None:
        buf.holding = False
        for record in buf.records:
            self.target.handle(record)
        buf.records.clear()

    @contextlib.contextmanager
    def request(self, trace_id: str, clock: Callable[[], float] = time.monotonic) -> Iterator[RequestBuffer]:
        buf = RequestBuffer(trace_id)
        token = _current.set(buf)
        started = clock()
        try:
            yield buf
        except BaseException:  # a cancelled request as well
            buf.errored = True
            raise
        finally:
            _current.reset(token)
            slow = clock() - started >= self.slow_seconds
            with self.lock:  # emit() runs under it too: no other thread adds a line between the decision and the end
                if buf.errored or slow or keep_trace(trace_id, self.rate):
                    self._flush(buf)
                buf.holding = False
                buf.records.clear()
