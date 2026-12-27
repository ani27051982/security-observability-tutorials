"""Integration: Prometheus scrapes the real Python app and the real Spring Boot jar; the same six PromQL
queries answer for both, and the error ratio matches the traffic sent.

Author: Animesh Kumar Dubey
"""
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from metrics_red.signals import SIGNALS
from metrics_testlib import prometheus, run_jar, scrape_config
from testkit import serve_python

LESSON = Path(__file__).resolve().parents[2]


def traffic(base: str, seconds: float, answers: list[int], fail_every: int = 5) -> None:
    deadline, i = time.monotonic() + seconds, 0
    while time.monotonic() < deadline:
        i += 1
        if i % fail_every == 0:  # handled and unhandled errors in turns
            answers.append(status(f"{base}/orders/o-{i}/pay?{'fail' if i % 2 else 'crash'}=true", "POST"))
        else:
            answers.append(status(f"{base}/orders/o-{i}", "GET"))


def status(url: str, method: str) -> int:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method=method), timeout=10) as r:
            r.read()
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def test_same_queries_for_python_and_java(tmp_path):
    with serve_python("metrics_red.app:app", cwd=LESSON / "python", env={"WORK_MS": "20"}) as py, \
            run_jar(LESSON / "java", args=["--work.ms=20"]) as (java, _):
        jobs = {"orders-python": [py.removeprefix("http://")], "orders-java": [java.removeprefix("http://")]}
        config = scrape_config(jobs, **{"orders-java": {"metrics_path": "/actuator/prometheus"}})
        with prometheus(config, tmp_path / "prom", name="metrics-01") as prom:
            answers = {"orders-python": [], "orders-java": []}
            workers = [threading.Thread(target=traffic, args=(base, 15, answers[job]))
                       for job, base in (("orders-python", py), ("orders-java", java))]
            for w in workers:
                w.start()
            for w in workers:
                w.join()
            prom.wait(f"count({SIGNALS['traffic']})", lambda v: v == 2, timeout=60)
            traffic_by_job = prom.by(SIGNALS["traffic"], "job")
            errors = prom.by(SIGNALS["errors"], "job")
            p99 = prom.by(SIGNALS["latency_p99"], "job")
            utilization = prom.by(SIGNALS["utilization"], "job")
            saturation = prom.by(SIGNALS["saturation"], "job")
            up = prom.by("up", "job")
            for job, codes in answers.items():  # every 5xx a client saw is counted, the crashes included
                failed = sum(code >= 500 for code in codes)
                # only the orders: the health check that waits for the jar can get a 503 while it is still starting
                orders = f'job="{job}", outcome="SERVER_ERROR", uri=~"/orders/.+"'
                prom.wait(f"sum(http_server_requests_seconds_count{{{orders}}})",
                          lambda v, n=failed: v == n, timeout=30)
    assert up == {"orders-python": 1.0, "orders-java": 1.0}
    assert set(traffic_by_job) == {"orders-python", "orders-java"} and min(traffic_by_job.values()) > 0
    for job in ("orders-python", "orders-java"):
        assert 0.1 <= errors[job] <= 0.3, errors  # one request in five fails, half of them by crashing
        assert 0.02 <= p99[job] <= 0.25, p99  # 20 ms of work: the 25 ms bucket or the one above
        assert 0 <= utilization[job] <= 1 and saturation[job] >= 0
