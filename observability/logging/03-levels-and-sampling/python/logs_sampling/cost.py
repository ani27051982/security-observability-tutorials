"""Measure each volume policy on the same traffic: lines, bytes, and what an on-call engineer can still find.

Author: Animesh Kumar Dubey

10,000 requests at 1,000 per second on a virtual clock (so the rate limiter sees real time passing and the
result is the same on every machine): every 100th request fails, every 50th is slow. For each policy:

* ``lines`` and ``bytes`` written, and ``gb_per_day`` at that rate;
* ``failed_requests_complete``: failed requests whose whole story (received, failed, completed) was written;
* ``requests_complete``: of the requests that left any line at all, the share that left every line.
"""

from __future__ import annotations

import io
import json

import structlog

from .app import configure, do_work

REQUESTS, RPS, FAIL_EVERY, SLOW_EVERY, SLOW_SECONDS = 10_000, 1_000, 100, 50, 1.5


class VirtualClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def trace_ids(n: int, seed: int = 20261219) -> list[str]:
    import random

    rnd = random.Random(seed)
    return [format(rnd.getrandbits(128), "032x") for _ in range(n)]


def simulate(policy: str, rate: float = 0.1, requests: int = REQUESTS) -> dict:
    out, clock = io.StringIO(), VirtualClock()
    buffer = configure(out, policy, rate=rate, clock=clock)
    for i, trace_id in enumerate(trace_ids(requests)):
        clock.now = i / RPS
        fail, slow = i % FAIL_EVERY == 0, i % SLOW_EVERY == 1
        times = iter([clock.now, clock.now + (SLOW_SECONDS if slow else 0.004)])
        with structlog.contextvars.bound_contextvars(trace_id=trace_id):
            if buffer is None:
                do_work(i, fail)
            else:
                with buffer.request(trace_id, clock=times.__next__):
                    do_work(i, fail)
    return measure(out.getvalue(), requests)


def measure(output: str, requests: int) -> dict:
    lines = [json.loads(line) for line in output.splitlines()]
    by_trace: dict[str, list[str]] = {}
    for line in lines:
        by_trace.setdefault(line["trace_id"], []).append(line["event"])
    failed = [events for events in by_trace.values() if "payment.failed" in events]
    complete_failed = [e for e in failed if {"request.received", "payment.failed", "request.completed"} <= set(e)]
    whole = [e for e in by_trace.values() if {"request.received", "request.completed"} <= set(e)
             and ("payment.failed" in e or "payment.authorized" in e)]
    size = len(output.encode())
    seconds = requests / RPS
    return {
        "lines": len(lines),
        "bytes": size,
        "gb_per_day": round(size / seconds * 86_400 / 1e9, 2),
        "failed_requests_complete": f"{len(complete_failed)}/{requests // FAIL_EVERY}",
        "requests_with_any_line": len(by_trace),
        "requests_complete": f"{len(whole)}/{len(by_trace)}",
        "suppressed_counts_reported": sum(line.get("suppressed", 0) for line in lines),
    }
