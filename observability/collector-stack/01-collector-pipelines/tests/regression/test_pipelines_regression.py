"""Regression: every config's pipeline graph and lint findings vs a golden file.

Author: Animesh Kumar Dubey
"""
from pathlib import Path

from testkit import golden

from collector_pipelines.lint import lint, load, render

CONFIGS = Path(__file__).resolve().parents[2] / "configs"


def test_pipeline_graphs_and_findings():
    out = {}
    for path in sorted(CONFIGS.rglob("*.yaml")):
        cfg = load(path)
        out[str(path.relative_to(CONFIGS))] = {"pipelines": render(cfg), "findings": lint(cfg)}
    golden(__file__, "pipelines.json", out)
