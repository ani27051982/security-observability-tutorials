"""Write prometheus/slo-burn-rate-rules.yaml from slo-spec.yaml and print the detection table.

Author: Animesh Kumar Dubey

Run: ``python -m slo_burnrate`` from the lesson's ``python/`` folder.
"""

from __future__ import annotations

import json
from pathlib import Path

from .rules import render
from .simulate import detection_table, outage_reset
from .spec import load

LESSON = Path(__file__).resolve().parents[2]
BURNS = [1, 2, 5, 6.5, 10, 15, 20, 50, 100, 1000]


def main() -> None:
    spec = load(LESSON / "slo-spec.yaml")
    (LESSON / "prometheus/slo-burn-rate-rules.yaml").write_text(render(spec), encoding="utf-8")
    for row in detection_table(spec, BURNS):
        print(json.dumps(row))
    print(json.dumps(outage_reset(spec, 20), indent=2))


if __name__ == "__main__":
    main()
