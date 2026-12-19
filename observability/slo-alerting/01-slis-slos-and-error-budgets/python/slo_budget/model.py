"""The data model: an SLO, a minute bucket of request counts, and requests folded into buckets.

Author: Animesh Kumar Dubey

An SLI is good events / valid events. Counting per minute keeps 30 days at 43,200 rows,
whatever the traffic, which is also how Prometheus counters see the world.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class SLO:
    name: str
    kind: str                      # "availability" or "latency"
    target: float                  # 0.999 means 99.9% of valid events must be good
    window_days: int = 30
    threshold_ms: float | None = None

    def __post_init__(self) -> None:
        if self.kind not in ("availability", "latency"):
            raise ValueError(f"unknown SLO kind {self.kind!r}")
        if not 0.0 < self.target < 1.0:
            raise ValueError("target must be between 0 and 1 (exclusive); 100% leaves no budget")
        if self.kind == "latency" and not self.threshold_ms:
            raise ValueError("a latency SLO needs threshold_ms")

    @property
    def budget_ratio(self) -> float:
        """The share of events allowed to be bad: 1 - target."""
        return round(1.0 - self.target, 12)


@dataclass(frozen=True)
class Bucket:
    """Counts for one minute. ``errors``: 5xx answers. ``slow``: non-5xx answers over the threshold."""
    minute: int
    total: int
    errors: int
    slow: int


@dataclass(frozen=True)
class Request:
    ts: float          # seconds since the epoch (or since any fixed start)
    status: int
    latency_ms: float
    path: str = "/"


# Requests that are not valid events: the SLI is about what users see, not about probes.
EXCLUDED_PATHS = ("/healthz", "/metrics")


def is_valid(r: Request) -> bool:
    """Health checks and scrapes are not user traffic; 4xx are the client's fault but still valid (good)."""
    return not r.path.startswith(EXCLUDED_PATHS)


def to_buckets(requests: Iterable[Request], threshold_ms: float) -> list[Bucket]:
    """Fold requests into per-minute buckets, oldest first, skipping invalid events."""
    counts: dict[int, list[int]] = {}
    for r in requests:
        if not is_valid(r):
            continue
        c = counts.setdefault(int(r.ts // 60), [0, 0, 0])
        c[0] += 1
        if r.status >= 500:
            c[1] += 1
        elif r.latency_ms > threshold_ms:
            c[2] += 1
    return [Bucket(m, *counts[m]) for m in sorted(counts)]


def bad_events(slo: SLO, b: Bucket) -> int:
    """Availability counts 5xx; latency counts slow answers (an error is not also counted as slow)."""
    return b.errors if slo.kind == "availability" else b.slow
