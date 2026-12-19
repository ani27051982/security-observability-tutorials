"""Fault injection state: a share of requests fails with 503, and every request can be slowed.

Author: Animesh Kumar Dubey

Deterministic like the SLO lessons: with ``error_rate=0.2`` exactly every fifth request fails.
"""

from __future__ import annotations

import math
import threading


class Faults:
    def __init__(self) -> None:
        self.error_rate, self.latency_ms, self.n = 0.0, 0, 0
        self.lock = threading.Lock()

    def set(self, error_rate: float, latency_ms: int) -> dict:
        with self.lock:
            self.error_rate, self.latency_ms, self.n = error_rate, latency_ms, 0
        return self.state()

    def state(self) -> dict:
        return {"error_rate": self.error_rate, "latency_ms": self.latency_ms}

    def next_fails(self) -> bool:
        with self.lock:
            self.n += 1
            return math.floor(self.n * self.error_rate) > math.floor((self.n - 1) * self.error_rate)
