"""Regression: probe verdicts for every failure mode, and the Alertmanager routing tree.

Author: Animesh Kumar Dubey
"""

from pathlib import Path

from fastapi.testclient import TestClient

from slo_synthetic.checks import load, run
from slo_synthetic.metrics import ProberMetrics
from slo_synthetic.target import create_app
from testkit import golden, need, sh

LESSON = Path(__file__).resolve().parents[2]


def test_verdicts_per_failure_mode_match_golden():
    target = TestClient(create_app(), base_url="http://target.test")
    config = load(LESSON / "probes.yaml", "http://target.test")
    out = {}
    for mode in ("ok", "down", "wrong_body", "read_fails"):
        target.put("/chaos", json={"mode": mode})
        out[mode] = {c.name: {"success": r.success, "status_code": r.status_code, "reason": r.reason}
                     for c in config.checks for r in [run(target, config, c)]}
    golden(__file__, "verdicts.json", out)


def test_prober_metric_names_match_golden():
    text = ProberMetrics(["orders-health"]).text().decode()
    names = sorted({line.split("{")[0].split(" ")[0] for line in text.splitlines() if not line.startswith("#")})
    names = [n for n in names if not n.endswith("_created")]  # a switch for the whole process, which other lessons turn off
    golden(__file__, "prober_metric_names.json", names)


def test_routing_tree_matches_golden():
    amtool = need("amtool")
    tree = sh([amtool, "config", "routes", f"--config.file={LESSON / 'alertmanager/alertmanager.yml'}"]).stdout
    golden(__file__, "routing_tree.txt", tree)
