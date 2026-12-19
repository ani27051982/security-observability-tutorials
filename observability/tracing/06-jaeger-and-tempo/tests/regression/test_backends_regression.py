"""Regression: the normalised trace as read back from Jaeger and from Tempo (recorded responses) vs a golden file.

Author: Animesh Kumar Dubey
"""
import json
from pathlib import Path

from testkit import golden

from tracing_backends.model import parse, tree

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def test_trees_from_both_backends():
    out = {}
    for backend in ("jaeger", "tempo"):
        spans = parse(json.loads((FIXTURES / f"{backend}_trace.json").read_text()))
        out[backend] = {"tree": tree(spans, show=("http.route", "http.response.status_code")),
                        "services": sorted({s.service for s in spans})}
    golden(__file__, "backend_trees.json", out)
