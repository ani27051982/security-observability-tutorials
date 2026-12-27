"""Unit tests: the committed rules are the generated ones, pass promtool's syntax check and its rule unit tests,
and the linter catches PromQL that is valid and wrong.

Author: Animesh Kumar Dubey
"""
from pathlib import Path

import yaml

from metrics_promql.lint import lint_expr, lint_rules, seconds
from metrics_promql.slo import BURN_ALERTS, ORDERS, SLO, generate, to_yaml
from metrics_testlib import promtool

LESSON = Path(__file__).resolve().parents[2]
RULES = LESSON / "rules" / "slo-rules.yml"


def test_committed_rules_are_generated():
    assert RULES.read_text() == to_yaml(generate(ORDERS)), "run: make rules"


def test_promtool_checks_and_unit_tests_pass():
    check = promtool("check", "rules", "rules/slo-rules.yml", cwd=LESSON)
    assert check.returncode == 0 and "SUCCESS: 12 rules found" in check.stdout, check.stdout + check.stderr
    test = promtool("test", "rules", "tests/promtool/slo-rules-test.yml", cwd=LESSON)
    assert test.returncode == 0 and "SUCCESS" in test.stdout, test.stdout + test.stderr


def test_burn_rates_spend_the_documented_share_of_a_30_day_budget():
    spent = {(sev, long): round(burn * seconds(long) / seconds("30d"), 3) for sev, long, _short, burn in BURN_ALERTS}
    assert spent == {("page", "1h"): 0.02, ("page", "6h"): 0.05, ("ticket", "1d"): 0.1, ("ticket", "3d"): 0.1}
    summaries = [generate(SLO("x", "j", o))["groups"][1]["rules"][0]["annotations"]["summary"] for o in (0.999, 0.9995)]
    assert [s.split()[4] for s in summaries] == ["99.9%", "99.95%"]
    assert SLO("x", "j", 0.999).budget == 0.001 and SLO("x", "j", 0.9995).budget == 0.0005


def test_generated_rules_lint_clean_and_alerts_have_short_windows():
    rules = generate(ORDERS, page_for="0s")
    assert lint_rules(rules) == []
    fast = next(r for r in rules["groups"][1]["rules"] if r["alert"].endswith("Fast"))
    assert fast["for"] == "0s" and "ratio_rate5m" in fast["expr"] and "ratio_rate1h" in fast["expr"]
    assert yaml.safe_load(to_yaml(rules)) == rules


def test_linter_catches_valid_but_wrong_promql():
    assert lint_expr("rate(process_resident_memory_bytes[5m])") == [
        "rate() of process_resident_memory_bytes, which does not look like a counter"]
    assert lint_expr("rate(http_server_requests_seconds_count[30s])") == [
        "rate(http_server_requests_seconds_count[30s]) is shorter than 4 scrape intervals (15s)"]
    assert lint_expr("histogram_quantile(0.99, sum by (job) (rate(x_bucket[5m])))") == [
        "histogram_quantile over an aggregation without le"]
    assert lint_expr("histogram_quantile(0.99, sum(rate(x_bucket[5m])))") == [
        "histogram_quantile over an aggregation without le"]
    for right in ("sum by (le) (rate(x_bucket[5m]))", "sum(rate(x_bucket[5m])) by (le, job)",
                  "sum without (instance) (rate(x_bucket[5m]))", "sum(rate(x_bucket[5m])) without (instance)"):
        assert lint_expr(f"histogram_quantile(0.99, {right})") == []
    for wrong in ("sum(rate(x_bucket[5m])) by (job)", "sum without (le) (rate(x_bucket[5m]))"):
        assert lint_expr(f"histogram_quantile(0.99, {wrong})") == ["histogram_quantile over an aggregation without le"]
    assert lint_expr("avg(histogram_quantile(0.99, sum by (le, instance) (rate(x_bucket[5m]))))") == [
        "averaging a quantile"]
    assert lint_expr("avg_over_time(job:latency:p99[1h])") == ["averaging a quantile"]
    bad = {"groups": [{"name": "g", "rules": [{"record": "errors_ratio", "expr": "rate(errors_total[5m])"}]}]}
    assert lint_rules(bad) == ["errors_ratio: recording rule name is not level:metric:operations"]
