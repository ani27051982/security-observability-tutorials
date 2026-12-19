"""Integration: Prometheus 3.17 scrapes the naive and the fixed app; a sample_limit protects it from the naive one.

Author: Animesh Kumar Dubey
"""
from pathlib import Path

from metrics_testlib import hit, prometheus, scrape_config
from testkit import serve_python

LESSON = Path(__file__).resolve().parents[2]


def test_sample_limit_drops_the_exploding_target(tmp_path):
    with serve_python("metrics_cardinality.app:app", cwd=LESSON / "python", env={"MODE": "naive"}) as naive, \
            serve_python("metrics_cardinality.app:app", cwd=LESSON / "python", env={"MODE": "fixed"}) as fixed:
        for i in range(300):
            for base in (naive, fixed):
                import urllib.request

                urllib.request.urlopen(urllib.request.Request(
                    f"{base}/users/u-{i}/orders/o-{i % 7}", headers={"x-user-id": f"u-{i}", "x-tenant": f"t-{i % 50}"}),
                    timeout=10).read()
        hit(naive + "/healthz")
        jobs = {"naive": [naive.removeprefix("http://")], "fixed": [fixed.removeprefix("http://")],
                "naive-unlimited": [naive.removeprefix("http://")]}
        limit = {"sample_limit": 1000}
        config = scrape_config(jobs, naive=limit, fixed=limit)
        with prometheus(config, tmp_path / "prom", name="metrics-04") as prom:
            prom.wait('scrape_samples_scraped{job="naive-unlimited"}', lambda v: v is not None and v >= 2400)
            prom.wait('up{job="naive"}', lambda v: v == 0)
            errors = {t["labels"]["job"]: t["lastError"] for t in prom.get("/api/v1/targets")["data"]["activeTargets"]}
            up = prom.by("up", "job")
            scraped = prom.by("scrape_samples_scraped", "job")
            series = prom.value('count({__name__=~"http_requests_seconds.*", job="naive-unlimited"})')
    assert up == {"naive": 0.0, "fixed": 1.0, "naive-unlimited": 1.0}  # over the limit: the whole scrape fails
    assert "sample limit exceeded" in errors["naive"] and errors["fixed"] == ""
    assert scraped["fixed"] == 21 * 8  # 20 tenants plus __other__, 8 series each
    assert series == 300 * 8
