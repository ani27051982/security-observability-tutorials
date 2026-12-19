"""Regression: the detection table, the reset comparison and the scaled rules against golden files.

Author: Animesh Kumar Dubey

The Java tests read the same golden files.
"""

from pathlib import Path

from slo_burnrate.__main__ import BURNS
from slo_burnrate.rules import render
from slo_burnrate.simulate import detection_table, outage_reset
from slo_burnrate.spec import load
from testkit import golden

LESSON = Path(__file__).resolve().parents[2]
SPEC = load(LESSON / "slo-spec.yaml")


def test_detection_table_matches_golden():
    golden(__file__, "detection_table.json", detection_table(SPEC, BURNS))


def test_outage_reset_matches_golden():
    golden(__file__, "outage_reset.json", {f"{m} min outage": outage_reset(SPEC, m) for m in (5, 20, 60)})


def test_scaled_rules_match_golden():
    golden(__file__, "rules_scale60.yaml", render(SPEC, scale=60))
