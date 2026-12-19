"""The SLO spec (slo-spec.yaml) and Prometheus durations.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

UNITS = {"d": 86400, "h": 3600, "m": 60, "s": 1}


def seconds(duration: str) -> int:
    """"1h" -> 3600. Only single-unit durations, which is all a burn-rate rule needs."""
    m = re.fullmatch(r"(\d+)([dhms])", duration)
    if not m:
        raise ValueError(f"bad duration {duration!r}")
    return int(m.group(1)) * UNITS[m.group(2)]


def duration(secs: int) -> str:
    """3600 -> "1h": the largest unit that divides exactly."""
    if secs <= 0:
        raise ValueError("a duration must be positive")
    for unit, size in UNITS.items():
        if secs % size == 0:
            return f"{secs // size}{unit}"
    raise AssertionError("unreachable")  # pragma: no cover


def number(x: float) -> str:
    """14.4 -> "14.4", 6.0 -> "6": how a person writes the number in a rule."""
    return str(int(x)) if float(x).is_integer() else repr(float(x))


@dataclass(frozen=True)
class Alert:
    name: str
    severity: str
    long: int          # seconds
    short: int
    burn_rate: float
    for_: int


@dataclass(frozen=True)
class Spec:
    service: str
    slo: str
    target: float
    window_days: int
    errors: str
    total: str
    alerts: tuple[Alert, ...]

    @property
    def budget_ratio(self) -> float:
        return 1.0 - self.target

    def budget_spent_at_threshold(self, a: Alert) -> float:
        """Share of the whole budget gone when the long window first crosses the threshold."""
        return a.burn_rate * a.long / (self.window_days * 86400)


def parse(doc: dict) -> Spec:
    alerts = []
    for a in doc["alerts"]:
        alert = Alert(a["name"], a["severity"], seconds(a["long"]), seconds(a["short"]), float(a["burn_rate"]),
                      seconds(a["for"]))
        if alert.short >= alert.long:
            raise ValueError(f"{alert.name}: the short window must be shorter than the long one")
        alerts.append(alert)
    s = doc["slo"]
    return Spec(doc["service"], s["name"], float(s["target"]), int(s.get("window_days", 30)), s["errors"], s["total"],
                tuple(alerts))


def load(path: Path | str) -> Spec:
    return parse(yaml.safe_load(Path(path).read_text(encoding="utf-8")))
