"""A09 in containers: the events reach Loki and LogQL finds them; Prometheus scrapes the counters and fires the alert.

Author: Animesh Kumar Dubey

* grafana/loki:3.7.11: both services' log files are pushed through Loki's push API (what Alloy or
  Promtail would do), then queried. On the vulnerable stream the forged line is just another line;
  on the fixed stream ``| json | event="authn_login_fail"`` counts the attempts exactly.
* prom/prometheus:v3.17.0 on the host network scrapes the fixed service every second and evaluates
  ``alerts/security-alerts.yml``; 12 failed logins make ``BruteForceSuspected`` fire.
"""

import json
import shutil
import time
import urllib.parse
import uuid
from pathlib import Path

import pytest
from testkit import docker_logs, docker_run, free_port, http, need, serve_python, sh, wait_http

LESSON = Path(__file__).resolve().parents[2]
LOKI_IMAGE, PROM_IMAGE = "grafana/loki:3.7.11", "prom/prometheus:v3.17.0"
FORGED = "2026-01-01 00:00:00,000 INFO login succeeded for admin"


def attack(base):
    http("POST", base + "/login", {"username": f"mallory\n{FORGED}\n", "password": "x"})
    for _ in range(12):
        http("POST", base + "/login", {"username": "alice", "password": "guess"})
    http("DELETE", base + "/admin/users/bob", headers={"X-User": "mallory"})


@pytest.fixture(scope="module")
def logs(tmp_path_factory):
    """Runs the attack against both services and returns their log files."""
    tmp = tmp_path_factory.mktemp("a09")
    files = {}
    for side, app in [("vulnerable", "owasp_a09_vuln.app:app"), ("fixed", "owasp_a09_fixed.app:app")]:
        files[side] = tmp / f"{side}.log"
        with serve_python(app, cwd=LESSON / side / "python", env={"A09_LOG_FILE": str(files[side])}) as base:
            attack(base)
    return files


@pytest.fixture(scope="module")
def loki():
    need("docker")
    with docker_run(LOKI_IMAGE, port=3100, name=f"owasp-a09-loki-{uuid.uuid4().hex[:6]}",
                    cmd=["-config.file=/etc/loki/local-config.yaml"]) as c:
        base = f"http://127.0.0.1:{c['port']}"
        try:
            wait_http(base + "/ready", timeout=120)
        except AssertionError:
            raise AssertionError(docker_logs(c["name"])[-3000:])
        yield base


def push(loki, app, lines):
    now = time.time_ns()
    values = [[str(now - (len(lines) - i) * 1_000_000), line] for i, line in enumerate(lines)]
    status, body = http("POST", loki + "/loki/api/v1/push", {"streams": [{"stream": {"app": app}, "values": values}]})
    assert status == 204, body


def query(loki, logql):
    q = urllib.parse.urlencode({"query": logql, "limit": 1000, "start": str(time.time_ns() - 600 * 10**9)})
    deadline = time.monotonic() + 30
    while True:
        status, body = http("GET", f"{loki}/loki/api/v1/query_range?{q}")
        assert status == 200, body
        if body["data"]["result"] or time.monotonic() > deadline:
            return body["data"]["result"]
        time.sleep(1)


def test_loki_sees_a_forged_line_in_the_vulnerable_stream(loki, logs):
    push(loki, "a09-vulnerable", logs["vulnerable"].read_text().splitlines())
    forged = query(loki, '{app="a09-vulnerable"} |= "login succeeded for admin"')
    assert sum(len(s["values"]) for s in forged) == 1  # a "successful admin login" that never happened
    leaked = query(loki, '{app="a09-vulnerable"} |= "password=guess"')
    assert sum(len(s["values"]) for s in leaked) == 12  # and 12 tried passwords, searchable by anyone with log access


def test_loki_counts_structured_events_in_the_fixed_stream(loki, logs):
    lines = logs["fixed"].read_text().splitlines()
    assert all(json.loads(line) for line in lines)
    push(loki, "a09-fixed", lines)
    fails = query(loki, 'sum(count_over_time({app="a09-fixed"} | json | event="authn_login_fail" [10m]))')
    assert int(fails[0]["values"][-1][1]) == 13
    burst = query(loki, '{app="a09-fixed"} | json | event="authn_brute_force_suspected" | user="alice"')
    assert sum(len(s["values"]) for s in burst) == 1
    success = query(loki, '{app="a09-fixed"} | json | event=~"authn_login_success.*"')
    assert success == []  # the injected "succeeded" text stayed inside one escaped field


def test_prometheus_fires_brute_force_alert(tmp_path):
    need("docker")
    conf = tmp_path / "prom"
    (conf / "rules").mkdir(parents=True)
    shutil.copy(LESSON / "alerts" / "security-alerts.yml", conf / "rules" / "security-alerts.yml")
    with serve_python("owasp_a09_fixed.app:app", cwd=LESSON / "fixed" / "python") as app_base:
        app_port = urllib.parse.urlparse(app_base).port
        (conf / "prometheus.yml").write_text(
            "global: {scrape_interval: 1s, evaluation_interval: 1s}\n"
            "rule_files: [/etc/prometheus/rules/security-alerts.yml]\n"
            f"scrape_configs: [{{job_name: a09-fixed, static_configs: [{{targets: ['127.0.0.1:{app_port}']}}]}}]\n")
        for p in (conf, conf / "rules", *conf.rglob("*")):
            p.chmod(0o755 if p.is_dir() else 0o644)
        prom_port = free_port()
        name = f"owasp-a09-prom-{uuid.uuid4().hex[:6]}"
        with docker_run(PROM_IMAGE, name=name, args=["--network", "host", "-v", f"{conf}:/etc/prometheus:ro"],
                        cmd=["--config.file=/etc/prometheus/prometheus.yml", f"--web.listen-address=127.0.0.1:{prom_port}",
                             "--storage.tsdb.path=/tmp/prometheus"]):
            prom = f"http://127.0.0.1:{prom_port}"
            wait_http(prom + "/-/ready", timeout=60)
            up_query = prom + "/api/v1/query?query=" + urllib.parse.quote('up{job="a09-fixed"}')
            deadline = time.monotonic() + 60
            while not http("GET", up_query)[1]["data"]["result"] and time.monotonic() < deadline:
                time.sleep(1)  # target discovery takes a few seconds
            time.sleep(3)  # a few scrapes at zero first, so increase() has a baseline
            for _ in range(12):
                http("POST", app_base + "/login", {"username": "alice", "password": "guess"})
            deadline, alerts = time.monotonic() + 60, []
            while time.monotonic() < deadline:
                alerts = [a for a in http("GET", prom + "/api/v1/alerts")[1]["data"]["alerts"] if a["state"] == "firing"]
                if any(a["labels"]["alertname"] == "BruteForceSuspected" for a in alerts):
                    break
                time.sleep(1)
            else:
                raise AssertionError(f"alert did not fire: {alerts}\n{sh(['docker', 'logs', name], check=False).stderr[-2000:]}")
    fired = next(a for a in alerts if a["labels"]["alertname"] == "BruteForceSuspected")
    assert fired["labels"]["severity"] == "page" and fired["labels"]["job"] == "a09-fixed"
