"""The build gate: fail on critical advisories and on anything in a must-fix list, unless accepted until a date.

Author: Animesh Kumar Dubey

A gate that fails on every advisory is switched off within a week (the old lockfile here has over a
hundred). This one fails on CVSS >= 9.0, on a watch list of advisories known to be exploited, and
on nothing else; accepted findings need a reason and an expiry date, so "accepted" cannot become
"forgotten".
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass

import yaml

from .normalise import Merged

# Must-fix list: advisories with widely published exploits (Log4Shell, Text4Shell, Spring4Shell).
# In production feed it from CISA's Known Exploited Vulnerabilities catalogue or EPSS, not by hand.
KNOWN_EXPLOITED = {"CVE-2021-44228", "CVE-2021-45046", "CVE-2022-42889", "CVE-2022-22965"}


@dataclass(frozen=True)
class Acceptance:
    id: str
    reason: str
    expires: dt.date


def load_acceptances(text: str) -> list[Acceptance]:
    out = []
    for item in yaml.safe_load(text) or []:
        if not item.get("reason") or not item.get("expires"):
            raise ValueError(f"acceptance for {item.get('id')} needs a reason and an expiry date")
        out.append(Acceptance(item["id"], item["reason"], dt.date.fromisoformat(str(item["expires"]))))
    return out


def blocking(merged: list[Merged], accepted: list[Acceptance], today: dt.date, min_severity: float = 9.0) -> list[Merged]:
    live = {a.id for a in accepted if a.expires >= today}
    out = []
    for m in merged:
        must_fix = bool(m.ids & KNOWN_EXPLOITED) or (m.severity is not None and m.severity >= min_severity)
        if must_fix and not (m.ids & live):
            out.append(m)
    return out
