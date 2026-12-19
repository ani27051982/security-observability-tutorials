"""What a line-based log shipper sees: one event per line, and whether each event can be queried.

Author: Animesh Kumar Dubey

Fluent Bit, the Collector's filelog receiver and Promtail all split a stream on newlines unless you
configure multiline rules. ``ship()`` does the same and reports, per line, whether it parsed as JSON
and which fields it has. The tests use it to measure the two formats against each other.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

FORGED = "bob\n2026-12-19 10:00:00,000 INFO auth login succeeded user=admin role=superuser"


@dataclass
class Shipped:
    events: list[dict] = field(default_factory=list)  # parsed JSON events
    raw: list[str] = field(default_factory=list)  # lines that were not JSON

    @property
    def total(self) -> int:
        return len(self.events) + len(self.raw)

    def with_level(self) -> int:
        """Events a query like ``level="error"`` can find."""
        return sum(1 for e in self.events if "level" in e)

    def find(self, **fields) -> list[dict]:
        return [e for e in self.events if all(e.get(k) == v for k, v in fields.items())]


def ship(output: str) -> Shipped:
    shipped = Shipped()
    for line in output.splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except ValueError:
            shipped.raw.append(line)
            continue
        if isinstance(value, dict):
            shipped.events.append(value)
        else:
            shipped.raw.append(line)
    return shipped


def forged_lines(output: str) -> list[str]:
    """Lines that claim an admin logged in: present only if the attacker's newline survived."""
    return [line for line in output.splitlines() if line.startswith("2026-12-19 10:00:00,000 INFO auth login succeeded")]
