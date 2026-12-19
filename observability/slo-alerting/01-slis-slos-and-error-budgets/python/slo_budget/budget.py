"""Error budgets and burn rates over trailing windows, with O(1) window sums from prefix sums.

Author: Animesh Kumar Dubey

* error budget  = (1 - target) x valid events in the window      (bad events you may have)
* consumed      = bad events / error budget                         (1.0 = all of it)
* burn rate     = (bad / valid in a window) / (1 - target)          (1.0 = exactly on budget)
* hours left    = remaining x window hours / burn rate               (at the current burn)
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import accumulate

from .model import SLO, Bucket, bad_events

BURN_WINDOWS = {"5m": 5, "1h": 60, "6h": 360, "1d": 1440, "3d": 4320}


def burn_rate(bad: int, total: int, slo: SLO) -> float:
    """How many times faster than "exactly on budget" the window burns. 0 with no traffic."""
    if total == 0:
        return 0.0
    return (bad / total) / slo.budget_ratio


@dataclass
class Window:
    """Prefix sums over contiguous minute buckets starting at minute ``start``."""
    start: int
    total: list[int]
    bad: list[int]

    @classmethod
    def of(cls, slo: SLO, buckets: list[Bucket]) -> "Window":
        if not buckets:
            return cls(0, [0], [0])
        start, end = buckets[0].minute, buckets[-1].minute
        totals, bads = [0] * (end - start + 1), [0] * (end - start + 1)
        for b in buckets:
            totals[b.minute - start] += b.total
            bads[b.minute - start] += bad_events(slo, b)
        return cls(start, [0, *accumulate(totals)], [0, *accumulate(bads)])

    def sums(self, end_minute: int, minutes: int) -> tuple[int, int]:
        """(valid, bad) for the ``minutes`` minutes ending with ``end_minute`` (inclusive)."""
        hi = min(max(end_minute - self.start + 1, 0), len(self.total) - 1)
        lo = min(max(end_minute - minutes - self.start + 1, 0), hi)
        return self.total[hi] - self.total[lo], self.bad[hi] - self.bad[lo]


def report(slo: SLO, window: Window, at_minute: int) -> dict:
    """The budget report at the end of ``at_minute``, over the SLO's trailing window."""
    total, bad = window.sums(at_minute, slo.window_days * 1440)
    allowed = slo.budget_ratio * total
    consumed = bad / allowed if allowed else 0.0
    burns = {name: burn_rate(*reversed(window.sums(at_minute, m)), slo) for name, m in BURN_WINDOWS.items()}
    remaining = 1.0 - consumed
    hours_left = None
    if burns["6h"] > 0:
        hours_left = max(remaining, 0.0) * slo.window_days * 24 / burns["6h"]
    return {
        "slo": slo.name,
        "target": slo.target,
        "events": total,
        "bad": bad,
        "sli": round(1.0 - bad / total, 6) if total else 1.0,
        "allowed_bad": round(allowed, 3),
        "budget_consumed": round(consumed, 6),
        "budget_remaining": round(remaining, 6),
        "burn_rates": {k: round(v, 4) for k, v in burns.items()},
        "hours_to_exhaustion": None if hours_left is None else round(hours_left, 2),
    }
