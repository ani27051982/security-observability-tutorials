"""Percentile arithmetic, measured: exact, averaged per instance, from classic buckets, from exponential buckets.

Author: Animesh Kumar Dubey

* ``exact``: sort the raw samples (what you cannot afford to keep in production);
* ``classic_quantile``: what PromQL's ``histogram_quantile`` does with ``le`` buckets: find the bucket that
  holds the rank, interpolate linearly inside it;
* ``exponential``: OpenTelemetry's exponential histogram / Prometheus native histogram buckets, whose
  boundaries grow by ``2 ** (2 ** -schema)`` (schema 3: about 9% per bucket), so the error is relative, not
  absolute, and nobody has to choose buckets;
* ``average_of_percentiles``: the mistake: a p99 per instance, then ``avg``.
"""

from __future__ import annotations

import math
import random
from bisect import bisect_left

PROMETHEUS_DEFAULT = (0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0)
SLO_BUCKETS = (0.025, 0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.75, 1.0, 1.5, 2.0)


def exact(samples: list[float], q: float) -> float:
    """Nearest-rank quantile of the raw samples."""
    ordered = sorted(samples)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def bucket_counts(samples: list[float], bounds: tuple[float, ...]) -> list[int]:
    """Cumulative counts per ``le`` bound, plus +Inf at the end (the exposition format)."""
    counts = [0] * (len(bounds) + 1)
    for v in samples:
        counts[bisect_left(bounds, v)] += 1
    cumulative, running = [], 0
    for c in counts:
        running += c
        cumulative.append(running)
    return cumulative


def classic_quantile(bounds: tuple[float, ...], cumulative: list[int], q: float) -> float:
    """PromQL ``histogram_quantile`` on one histogram (bounds without +Inf, cumulative with it)."""
    total = cumulative[-1]
    if total == 0:
        return math.nan
    rank = q * total
    i = next(i for i, c in enumerate(cumulative) if c >= rank)
    if i == len(bounds):  # the rank is in +Inf: Prometheus returns the highest finite bound
        return bounds[-1]
    lower = bounds[i - 1] if i > 0 else 0.0
    below = cumulative[i - 1] if i > 0 else 0
    return lower + (bounds[i] - lower) * (rank - below) / (cumulative[i] - below)


def exponential_index(value: float, schema: int) -> int:
    """Bucket ``i`` holds values in ``(base**(i-1), base**i]`` with ``base = 2 ** (2 ** -schema)``."""
    return math.ceil(math.log2(value) * 2 ** schema)


def exponential_quantile(samples: list[float], q: float, schema: int = 3) -> float:
    """PromQL ``histogram_quantile`` on a native histogram: it interpolates exponentially, as the buckets grow."""
    counts: dict[int, int] = {}
    for v in samples:
        idx = exponential_index(v, schema)
        counts[idx] = counts.get(idx, 0) + 1
    base = 2 ** (2 ** -schema)
    rank, running = q * len(samples), 0
    for idx in sorted(counts):
        if running + counts[idx] >= rank:
            lower, upper = base ** (idx - 1), base ** idx
            return lower * (upper / lower) ** ((rank - running) / counts[idx])
        running += counts[idx]
    raise AssertionError("unreachable")


def average_of_percentiles(per_instance: list[list[float]], q: float) -> float:
    return sum(exact(s, q) for s in per_instance) / len(per_instance)


def fleet(seed: int = 7) -> list[list[float]]:
    """Four instances: three healthy (median 40 ms, 3,000 requests each), one degraded (median 300 ms,
    1,000 requests, fewer because the load balancer sends less to a slow instance)."""
    rnd = random.Random(seed)
    healthy = [[rnd.lognormvariate(math.log(0.04), 0.5) for _ in range(3_000)] for _ in range(3)]
    degraded = [rnd.lognormvariate(math.log(0.3), 0.6) for _ in range(1_000)]
    return [*healthy, degraded]


def report(per_instance: list[list[float]], q: float = 0.99) -> dict:
    """Every estimate of the fleet-wide quantile, with its error against the exact value."""
    merged = [v for s in per_instance for v in s]
    truth = exact(merged, q)
    estimates = {
        "exact (raw samples)": truth,
        "avg of per-instance quantiles": average_of_percentiles(per_instance, q),
        "max of per-instance quantiles": max(exact(s, q) for s in per_instance),
        "classic, Prometheus default buckets": classic_quantile(PROMETHEUS_DEFAULT, bucket_counts(merged, PROMETHEUS_DEFAULT), q),
        "classic, SLO buckets": classic_quantile(SLO_BUCKETS, bucket_counts(merged, SLO_BUCKETS), q),
        "exponential, schema 3": exponential_quantile(merged, q, 3),
        "exponential, schema 0": exponential_quantile(merged, q, 0),
    }
    return {name: {"seconds": round(v, 4), "error_pct": round((v - truth) / truth * 100, 1)}
            for name, v in estimates.items()}
