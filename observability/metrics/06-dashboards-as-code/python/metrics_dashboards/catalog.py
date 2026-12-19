"""The metrics a dashboard may query: what lesson 01's services expose and what lesson 05's rules record.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml

SECTION = Path(__file__).resolve().parents[3]
CONTRACT = SECTION / "01-red-use-and-golden-signals" / "tests" / "regression" / "golden" / "metric_contract.json"
RULES = SECTION / "05-promql-and-recording-rules" / "rules" / "slo-rules.yml"


def known_metrics(contract: Path = CONTRACT, rules: Path = RULES) -> set[str]:
    names = {sample for family in json.loads(contract.read_text()).values() for sample in family["samples"]}
    for group in yaml.safe_load(rules.read_text())["groups"]:
        names |= {r["record"] for r in group["rules"] if "record" in r}
    return names
