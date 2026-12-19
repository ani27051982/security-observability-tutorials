"""Minute-by-minute simulation of a burn-rate alert: when does it fire, and when does it reset?

Author: Animesh Kumar Dubey

Traffic is constant per minute, so a window's error ratio is the mean of its minutes' ratios.
An alert is pending from the first minute its condition holds and fires once it has held for
``for`` (Prometheus semantics with a 1-minute evaluation interval). Passing ``short=None``
simulates a naive single-window alert for comparison.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import accumulate

from .spec import Alert, Spec


@dataclass(frozen=True)
class Outcome:
    first_firing: int | None      # minute index, or None
    resolved: int | None          # first minute it stopped firing after firing


def simulate(spec: Spec, alert: Alert, ratios: list[float], short_window: bool = True) -> Outcome:
    prefix = [0.0, *accumulate(ratios)]
    long_m, short_m, for_m = alert.long // 60, alert.short // 60, alert.for_ // 60
    threshold = alert.burn_rate * spec.budget_ratio

    def mean(t: int, minutes: int) -> float:
        lo = max(t + 1 - minutes, 0)
        return (prefix[t + 1] - prefix[lo]) / (t + 1 - lo)

    pending_since, first_firing = None, None
    for t in range(len(ratios)):
        holds = mean(t, long_m) > threshold and (not short_window or mean(t, short_m) > threshold)
        if holds:
            pending_since = t if pending_since is None else pending_since
            if first_firing is None and t - pending_since >= for_m:
                first_firing = t
        else:
            pending_since = None
            if first_firing is not None:
                return Outcome(first_firing, t)
    return Outcome(first_firing, None)


def constant_burn(spec: Spec, burn: float, history_minutes: int, minutes: int, baseline_burn: float = 0.1) -> list[float]:
    """``history_minutes`` at the baseline, then ``minutes`` at ``burn``."""
    return [baseline_burn * spec.budget_ratio] * history_minutes + [burn * spec.budget_ratio] * minutes


def detection_table(spec: Spec, burns: list[float], horizon_minutes: int = 3 * 1440) -> list[dict]:
    """For each burn rate: minutes from onset to firing, per alert, and the budget spent by then."""
    history = max(a.long for a in spec.alerts) // 60
    rows = []
    for burn in burns:
        ratios = constant_burn(spec, burn, history, horizon_minutes)
        row = {"burn_rate": burn, "budget_gone_in_hours": round(spec.window_days * 24 / burn, 1)}
        for a in spec.alerts:
            o = simulate(spec, a, ratios)
            minutes = None if o.first_firing is None else o.first_firing - history + 1
            row[a.name] = None if minutes is None else {
                "minutes": minutes, "budget_spent_pct": round(burn * minutes / (spec.window_days * 1440) * 100, 2)}
        rows.append(row)
    return rows


def outage_reset(spec: Spec, outage_minutes: int, error_ratio: float = 1.0) -> dict:
    """A total outage of ``outage_minutes``: when each alert fires and how long it keeps paging after."""
    history = max(a.long for a in spec.alerts) // 60
    ratios = ([0.1 * spec.budget_ratio] * history + [error_ratio] * outage_minutes
              + [0.1 * spec.budget_ratio] * (8 * 60))
    out = {}
    for a in spec.alerts:
        for label, short in (("multi-window", True), ("long window only", False)):
            o = simulate(spec, a, ratios, short_window=short)
            end = history + outage_minutes
            out[f"{a.name} ({label})"] = {
                "fires_after_onset_min": None if o.first_firing is None else o.first_firing - history + 1,
                "still_firing_after_recovery_min": None if o.resolved is None else o.resolved - end,
            }
    return out
