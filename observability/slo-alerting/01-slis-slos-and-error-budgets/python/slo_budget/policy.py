"""The error budget policy: SLOs and an ordered list of rules, loaded from budget-policy.yaml.

Author: Animesh Kumar Dubey

A policy turns numbers into a decision that people agreed on in advance, so nobody argues
about whether to freeze releases in the middle of an incident.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .model import SLO

CONDITIONS = {
    "budget_remaining_at_most": lambda r, v: r["budget_remaining"] <= v,
    "budget_remaining_below": lambda r, v: r["budget_remaining"] < v,
    "burn_rate_1h_at_least": lambda r, v: r["burn_rates"]["1h"] >= v,
    "burn_rate_6h_at_least": lambda r, v: r["burn_rates"]["6h"] >= v,
}


@dataclass(frozen=True)
class Rule:
    decision: str
    action: str
    when: dict = field(default_factory=dict)

    def matches(self, report: dict) -> bool:
        return all(CONDITIONS[k](report, v) for k, v in self.when.items())


@dataclass(frozen=True)
class Policy:
    slos: tuple[SLO, ...]
    rules: tuple[Rule, ...]

    def decide(self, report: dict) -> Rule:
        for rule in self.rules:
            if rule.matches(report):
                return rule
        raise ValueError("no rule matched; end the policy with a rule that has no conditions")

    def slo(self, name: str) -> SLO:
        for s in self.slos:
            if s.name == name:
                return s
        raise KeyError(name)


def parse(doc: dict) -> Policy:
    rules = []
    for r in doc["rules"]:
        unknown = set(r.get("when") or {}) - set(CONDITIONS)
        if unknown:
            raise ValueError(f"unknown condition(s) {sorted(unknown)} in rule {r['decision']!r}")
        rules.append(Rule(r["decision"], r["action"], dict(r.get("when") or {})))
    if not rules or rules[-1].when:
        raise ValueError("the last rule must have no conditions, so every report gets a decision")
    slos = tuple(SLO(s["name"], s["kind"], s["target"], s.get("window_days", 30), s.get("threshold_ms"))
                 for s in doc["slos"])
    return Policy(slos, tuple(rules))


def load(path: Path | str) -> Policy:
    return parse(yaml.safe_load(Path(path).read_text(encoding="utf-8")))
