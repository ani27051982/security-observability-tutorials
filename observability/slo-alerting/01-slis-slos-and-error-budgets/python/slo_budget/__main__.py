"""Print the 60-day worked example: the daily budget table and every policy decision change.

Author: Animesh Kumar Dubey

Run: ``python -m slo_budget`` from the lesson's ``python/`` folder.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import policy, timeline, traffic

LESSON = Path(__file__).resolve().parents[2]


def main() -> dict:
    pol = policy.load(LESSON / "budget-policy.yaml")
    buckets = traffic.generate(traffic.load(LESSON / "scenario.yaml"))
    result = timeline.replay(pol, buckets, first_day=30)
    for name, r in result.items():
        print(f"== {name}")
        for c in r["changes"]:
            print(json.dumps(c))
    return result


if __name__ == "__main__":
    main()
