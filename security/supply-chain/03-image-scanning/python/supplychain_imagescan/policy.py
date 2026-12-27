"""The severity gate and the acceptance file, as the build sees them.

Author: Animesh Kumar Dubey

Trivy can gate by itself (``--severity CRITICAL --exit-code 1 --ignorefile .trivyignore.yaml``). The
same rules are written out here so they can be tested without a database, and so the acceptance
file can be linted in review: every entry needs a statement and an expiry no further than
``max_days`` ahead, because an acceptance without an end date is a permanent hole.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass

import yaml

from .trivy import SEVERITIES, Finding


@dataclass(frozen=True)
class Acceptance:
    id: str
    statement: str
    expires: dt.date | None


def load(text: str) -> list[Acceptance]:
    doc = yaml.safe_load(text) or {}
    out = []
    for v in doc.get("vulnerabilities", []):
        exp = v.get("expired_at")
        out.append(Acceptance(v["id"], v.get("statement", ""), dt.date.fromisoformat(str(exp)) if exp else None))
    return out


def lint(accepted: list[Acceptance], today: dt.date, max_days: int = 90) -> list[str]:
    problems = []
    for a in accepted:
        if not a.statement.strip():
            problems.append(f"{a.id}: no statement")
        if a.expires is None:
            problems.append(f"{a.id}: no expired_at")
        elif a.expires <= today:
            problems.append(f"{a.id}: expired on {a.expires}")
        elif (a.expires - today).days > max_days:
            problems.append(f"{a.id}: expires more than {max_days} days ahead")
    return problems


def blocking(found: list[Finding], accepted: list[Acceptance], today: dt.date, fail_on: str = "CRITICAL") -> list[Finding]:
    """Findings at or above ``fail_on`` that no live acceptance covers."""
    floor = SEVERITIES.index(fail_on)
    # Over on the expiry date itself: Trivy reads the date as midnight UTC, the moment that day begins.
    live = {a.id for a in accepted if a.expires is None or a.expires > today}
    return [f for f in found if SEVERITIES.index(f.severity) >= floor and f.id not in live]
