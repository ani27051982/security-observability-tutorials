"""Replay a month of buckets through the budget and the policy: a daily table and every decision change.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

from .budget import Window, report
from .model import Bucket
from .policy import Policy


def clock(minute: int) -> str:
    """Minute index as "day 38 10:05"."""
    return f"day {minute // 1440} {minute % 1440 // 60:02d}:{minute % 60:02d}"


def replay(policy: Policy, buckets: list[Bucket], first_day: int, step_minutes: int = 5) -> dict:
    """Evaluate every SLO every ``step_minutes`` from ``first_day`` to the end of the data."""
    out = {}
    last_minute = buckets[-1].minute
    for slo in policy.slos:
        window = Window.of(slo, buckets)
        daily, changes, previous = [], [], None
        for m in range(first_day * 1440 + step_minutes - 1, last_minute + 1, step_minutes):
            r = report(slo, window, m)
            decision = policy.decide(r).decision
            if decision != previous:
                changes.append({"at": clock(m + 1), "decision": decision,
                                "budget_remaining": round(r["budget_remaining"], 4),
                                "burn_1h": round(r["burn_rates"]["1h"], 2),
                                "burn_6h": round(r["burn_rates"]["6h"], 2)})
                previous = decision
            if (m + 1) % 1440 == 0:
                daily.append({"day": m // 1440, "sli": r["sli"], "budget_remaining": round(r["budget_remaining"], 4),
                              "burn_1d": r["burn_rates"]["1d"], "decision": decision})
        out[slo.name] = {"daily": daily, "changes": changes}
    return out
