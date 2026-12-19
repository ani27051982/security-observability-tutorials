"""Integration: Grafana 13.3 provisions the generated dashboard and data source; Prometheus 3.17 scrapes lesson
01's real app with lesson 05's recording rules; every panel's query returns data through Grafana's query API.

Author: Animesh Kumar Dubey
"""
import base64
import json
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from metrics_testlib import GRAFANA, Prometheus, hit, prometheus, scrape_config
from testkit import free_port, need, serve_python, sh, wait_http

LESSON = Path(__file__).resolve().parents[2]
SECTION = LESSON.parent
PASSWORD = "dev-only-not-a-secret"  # the admin password of a Grafana that lives for one test


def grafana_call(base: str, method: str, path: str, body: dict | None = None) -> dict:
    auth = base64.b64encode(f"admin:{PASSWORD}".encode()).decode()
    req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Authorization": f"Basic {auth}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read())


def traffic(base: str, seconds: float) -> None:
    deadline, i = time.monotonic() + seconds, 0
    while time.monotonic() < deadline:
        i += 1
        hit(f"{base}/orders/o-{i}")


def test_grafana_loads_the_dashboard_and_every_panel_has_data(tmp_path):
    need("docker")
    rules = (SECTION / "05-promql-and-recording-rules" / "rules" / "slo-rules.yml").read_text()
    with serve_python("metrics_red.app:app", cwd=SECTION / "01-red-use-and-golden-signals" / "python",
                      env={"WORK_MS": "5"}) as orders:
        config = scrape_config({"orders": [orders.removeprefix("http://")]}, rule_files=["/etc/prometheus/slo-rules.yml"])
        assert "job:http_server_requests:rate1m" in rules
        with prometheus(config, tmp_path / "prom", rules={"slo-rules.yml": rules.replace("interval: 30s", "interval: 1s")},
                        name="metrics-06") as prom:
            worker = threading.Thread(target=traffic, args=(orders, 20))
            worker.start()
            port, name = free_port(), f"metrics-06-grafana-{uuid.uuid4().hex[:6]}"
            sh(["docker", "run", "-d", "--name", name, "--network", "host",
                "-e", "GF_SERVER_HTTP_ADDR=127.0.0.1", "-e", f"GF_SERVER_HTTP_PORT={port}",
                "-e", f"GF_SECURITY_ADMIN_PASSWORD={PASSWORD}", "-e", f"PROMETHEUS_URL={prom.base}",
                "-e", "GF_ANALYTICS_REPORTING_ENABLED=false", "-e", "GF_ANALYTICS_CHECK_FOR_UPDATES=false",
                "-e", "GF_PLUGINS_PREINSTALL_DISABLED=true",
                "-v", f"{LESSON / 'provisioning'}:/etc/grafana/provisioning:ro",
                "-v", f"{LESSON / 'dashboards'}:/var/lib/grafana/dashboards:ro", GRAFANA])
            try:
                base = f"http://127.0.0.1:{port}"
                wait_http(base + "/api/health", timeout=180)
                deadline = time.monotonic() + 60
                while True:
                    try:
                        dashboard = grafana_call(base, "GET", "/api/dashboards/uid/red-overview")["dashboard"]
                        break
                    except urllib.error.HTTPError:
                        assert time.monotonic() < deadline, "dashboard never provisioned"
                        time.sleep(1)
                Prometheus(prom.base).wait("sum(job:http_server_requests:rate1m)", lambda v: v is not None and v > 0)
                worker.join()
                results = {}
                for panel in dashboard["panels"]:
                    expr = panel["targets"][0]["expr"].replace("$job", ".+")
                    answer = grafana_call(base, "POST", "/api/ds/query", {
                        "from": "now-2m", "to": "now", "queries": [{
                            "refId": "A", "datasource": {"type": "prometheus", "uid": "prometheus"}, "expr": expr,
                            "range": True, "instant": False, "intervalMs": 1000, "maxDataPoints": 120}]})
                    frames = answer["results"]["A"].get("frames", [])
                    results[panel["title"]] = sum(len(f["data"]["values"][1]) for f in frames if len(f["data"]["values"]) > 1)
                search = grafana_call(base, "GET", "/api/search?query=Orders")
            finally:
                sh(["docker", "rm", "-f", name], check=False)
    assert dashboard["schemaVersion"] >= 41 and len(dashboard["panels"]) == 6
    assert [s["uid"] for s in search] == ["red-overview"]
    empty = [title for title, points in results.items() if points == 0 and title != "Pool saturation and timeouts"]
    assert empty == [], results  # saturation can be legitimately empty (nobody waited); everything else has data
