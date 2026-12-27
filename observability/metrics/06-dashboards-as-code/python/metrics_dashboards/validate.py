"""Checks a generated dashboard the way a reviewer would, so the reviewer does not have to.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import re

PROMQL_WORDS = {"sum", "max", "min", "avg", "by", "without", "rate", "irate", "increase", "histogram_quantile", "or",
                "and", "unless", "le", "job", "status", "outcome", "count", "topk", "on", "ignoring", "bool"}


def metric_names(expr: str) -> set[str]:
    """Identifiers in a query that are metric names (not functions, keywords, labels, or ``$variables``)."""
    without_strings = re.sub(r'"[^"]*"', '""', expr)
    without_labels = re.sub(r"\{[^}]*\}", "", without_strings)
    without_ranges = re.sub(r"\[[^\]]*\]", "", without_labels)
    without_groupings = re.sub(r"\b(by|without|on|ignoring)\s*\([^)]*\)", "", without_ranges)
    names = set(re.findall(r"(?<![$\w])([a-zA-Z_:][a-zA-Z0-9_:]*)\s*(?![\w(])", without_groupings))
    return {n for n in names if n not in PROMQL_WORDS and not re.fullmatch(r"\d.*", n)}


def validate(dashboard: dict, known_metrics: set[str], datasource_uid: str) -> list[str]:
    problems = []
    ids = [p["id"] for p in dashboard["panels"]]
    if len(ids) != len(set(ids)):
        problems.append("duplicate panel ids")
    cells = {}
    for p in dashboard["panels"]:
        g = p["gridPos"]
        if g["x"] < 0 or g["x"] + g["w"] > 24:
            problems.append(f"panel {p['id']} is outside the 24-column grid")
        for x in range(g["x"], g["x"] + g["w"]):
            for y in range(g["y"], g["y"] + g["h"]):
                if (x, y) in cells:
                    problems.append(f"panels {cells[(x, y)]} and {p['id']} overlap")
                    break
                cells[(x, y)] = p["id"]
            else:
                continue
            break
        if p["datasource"]["uid"] != datasource_uid:
            problems.append(f"panel {p['id']} uses data source {p['datasource']['uid']}")
        for t in p["targets"]:
            for name in metric_names(t["expr"]) - known_metrics:
                problems.append(f"panel {p['id']} ({p['title']}) queries unknown metric {name}")
            for var in re.findall(r"\$\{?(\w+)", t["expr"]):
                defined = {v["name"] for v in dashboard["templating"]["list"]}
                if not var.startswith("__") and var not in defined:
                    problems.append(f"panel {p['id']} uses undefined variable ${var}")
    return problems
