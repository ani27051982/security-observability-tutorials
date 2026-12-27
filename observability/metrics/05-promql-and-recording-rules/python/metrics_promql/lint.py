"""Catch the PromQL mistakes that pass ``promtool check rules`` but give wrong numbers.

Author: Animesh Kumar Dubey

promtool checks syntax; these checks look for patterns that are valid and wrong:

* ``rate``/``increase``/``irate`` of a series that is not a counter (no ``_total``, ``_count``, ``_sum``, ``_bucket``);
* ``histogram_quantile`` over an aggregation that drops ``le``;
* averaging a quantile (``avg(histogram_quantile(...))``, ``avg_over_time`` of a quantile recording);
* a range shorter than four scrape intervals (``rate`` needs at least two samples, four gives slack for a missed scrape);
* a recording rule name that does not follow ``level:metric:operations``.
"""

from __future__ import annotations

import re

COUNTER_SUFFIXES = ("_total", "_count", "_sum", "_bucket")
DURATION = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def seconds(duration: str) -> int:
    return sum(int(n) * DURATION[u] for n, u in re.findall(r"(\d+)([smhdw])", duration))


def keeps_le(aggregation: str) -> bool:
    """What follows ``sum``: ``by (le) (...)`` or ``(...) by (le)``; ``without`` keeps every label it does not name."""
    grouping = re.compile(r"\s*(by|without)\s*\(([^)]*)\)")
    found, depth = grouping.match(aggregation), 0
    for i, ch in enumerate(aggregation if not found else ""):
        depth += {"(": 1, ")": -1}.get(ch, 0)
        if ch == ")" and depth == 0:  # the end of the aggregation's argument
            found = grouping.match(aggregation, i + 1)
            break
    if not found:
        return False
    named = "le" in [label.strip() for label in found[2].split(",")]
    return named if found[1] == "by" else not named


def lint_expr(expr: str, scrape_interval: str = "15s") -> list[str]:
    findings = []
    for fn, metric, window in re.findall(r"\b(rate|irate|increase)\(\s*([a-zA-Z_:][a-zA-Z0-9_:]*)\s*(?:\{[^}]*\})?\s*\[(\w+)\]", expr):
        if not metric.endswith(COUNTER_SUFFIXES) and not metric.startswith("slo:"):
            findings.append(f"{fn}() of {metric}, which does not look like a counter")
        if seconds(window) < 4 * seconds(scrape_interval):
            findings.append(f"{fn}({metric}[{window}]) is shorter than 4 scrape intervals ({scrape_interval})")
    for m in re.finditer(r"histogram_quantile\(\s*[\d.]+\s*,\s*(?:sum|max|min)\b", expr):
        if not keeps_le(expr[m.end():]):
            findings.append("histogram_quantile over an aggregation without le")
    if re.search(r"\bavg(_over_time)?\s*(by\s*\([^)]*\)\s*)?\(\s*histogram_quantile", expr) or re.search(r"avg_over_time\([^)]*p\d+", expr):
        findings.append("averaging a quantile")
    return findings


def lint_rules(rules: dict, scrape_interval: str = "15s") -> list[str]:
    findings = []
    for group in rules["groups"]:
        for rule in group["rules"]:
            name = rule.get("record") or rule.get("alert")
            if "record" in rule and not re.fullmatch(r"[a-z_]+:[a-z0-9_]+:[a-z0-9_]+", rule["record"]):
                findings.append(f"{name}: recording rule name is not level:metric:operations")
            findings += [f"{name}: {f}" for f in lint_expr(rule["expr"], scrape_interval)]
    return findings
