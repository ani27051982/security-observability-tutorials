"""Integration: Prometheus 3.17 loads the generated rules, scrapes lesson 01's real orders app while 10% of
requests fail (a 100x burn), records the error ratio and fires the fast-burn page.

Author: Animesh Kumar Dubey
"""
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from metrics_promql.slo import ORDERS, generate, to_yaml
from metrics_testlib import prometheus, scrape_config
from testkit import serve_python

LESSON = Path(__file__).resolve().parents[2]
ORDERS_APP = LESSON.parent / "01-red-use-and-golden-signals" / "python"


def traffic(base: str, seconds: float) -> None:
    deadline, i = time.monotonic() + seconds, 0
    while time.monotonic() < deadline:
        i += 1
        fail = i % 10 == 0
        req = urllib.request.Request(f"{base}/orders/o-{i}/pay?fail={str(fail).lower()}", data=b"", method="POST")
        try:
            urllib.request.urlopen(req, timeout=10).read()
        except urllib.error.HTTPError:
            pass


def test_rules_record_and_page(tmp_path):
    rules = generate(ORDERS, page_for="0s")  # the same rules, minus the wait, so the test does not take minutes
    for group in rules["groups"]:
        group["interval"] = "1s"
    with serve_python("metrics_red.app:app", cwd=ORDERS_APP, env={"WORK_MS": "1"}) as orders:
        config = scrape_config({"orders": [orders.removeprefix("http://")]}, rule_files=["/etc/prometheus/slo-rules.yml"])
        with prometheus(config, tmp_path / "prom", rules={"slo-rules.yml": to_yaml(rules)}, name="metrics-05") as prom:
            worker = threading.Thread(target=traffic, args=(orders, 20))
            worker.start()
            firing = prom.wait('ALERTS{alertname="OrdersAvailabilityErrorBudgetBurnFast", alertstate="firing"}', timeout=60)
            ratio = prom.value('slo:sli_error:ratio_rate5m{slo="OrdersAvailability"}')
            slow = prom.wait('ALERTS{alertname="OrdersAvailabilityErrorBudgetBurnSlow", alertstate="pending"}', timeout=30)
            worker.join()
            loaded = prom.get("/api/v1/rules")["data"]["groups"]
    assert firing == 1.0
    assert 0.07 <= ratio <= 0.13  # one request in ten fails
    assert slow == 1.0  # 100x also exceeds the ticket thresholds; "for: 15m" was kept, so it is pending
    assert sum(len(g["rules"]) for g in loaded) == 12
