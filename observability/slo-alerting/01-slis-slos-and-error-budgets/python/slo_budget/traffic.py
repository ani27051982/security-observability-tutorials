"""Deterministic minute buckets for the worked example (same numbers in Python and Java).

Author: Animesh Kumar Dubey

Traffic follows a daily triangle (500 requests a minute at midnight, 1,100 at noon). Errors and
slow answers are a rate in parts per million; the fractional part of each minute's expected
count is resolved with a 64-bit linear congruential generator, so the expected value is exact
and both languages produce identical buckets without sharing a random library.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from .model import Bucket

MASK = (1 << 64) - 1


class Lcg:
    """Knuth's MMIX LCG; ``next()`` returns the top 31 bits."""

    def __init__(self, seed: int) -> None:
        self.state = seed & MASK

    def next(self) -> int:
        self.state = (self.state * 6364136223846793005 + 1442695040888963407) & MASK
        return self.state >> 33


def requests_per_minute(minute: int) -> int:
    hour = (minute // 60) % 24
    return 500 + 50 * min(hour, 24 - hour)


def _count(total: int, ppm: int, rng: Lcg) -> int:
    whole, frac = divmod(total * ppm, 1_000_000)
    return whole + (1 if rng.next() % 1_000_000 < frac else 0)


def incident_minutes(inc: dict) -> range:
    hh, mm = map(int, inc["start"].split(":"))
    start = inc["day"] * 1440 + hh * 60 + mm
    return range(start, start + inc["minutes"])


def generate(scenario: dict) -> list[Bucket]:
    rng = Lcg(scenario["seed"])
    base = scenario["baseline"]
    error_ppm = [base["error_ppm"]] * (scenario["days"] * 1440)
    slow_ppm = [base["slow_ppm"]] * (scenario["days"] * 1440)
    for inc in scenario.get("incidents", []):
        for m in incident_minutes(inc):
            error_ppm[m] = inc.get("error_ppm", error_ppm[m])
            slow_ppm[m] = inc.get("slow_ppm", slow_ppm[m])
    buckets = []
    for m in range(scenario["days"] * 1440):
        total = requests_per_minute(m)
        errors = _count(total, error_ppm[m], rng)
        slow = _count(total - errors, slow_ppm[m], rng)
        buckets.append(Bucket(m, total, errors, slow))
    return buckets


def load(path: Path | str) -> dict:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))
