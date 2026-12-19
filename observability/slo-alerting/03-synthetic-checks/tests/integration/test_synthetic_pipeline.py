"""Integration: target app -> prober -> Prometheus -> Alertmanager -> webhook, plus the real blackbox exporter.

Author: Animesh Kumar Dubey

Everything runs for real on 127.0.0.1: the app under test and the prober (uvicorn processes),
Prometheus, Alertmanager and the blackbox exporter (containers on the host network), and a
webhook receiver inside this test. The alert rules are loaded with shorter windows and ``for``
durations (listed in SHORTER) so a page arrives within seconds instead of minutes.
"""

import contextlib
import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from slo_promkit import alertmanager, prometheus, wait_alert, wait_targets_up
from testkit import docker_logs, free_port, http, serve_python, sh, wait_http

LESSON = Path(__file__).resolve().parents[2]
QUIET = {"UVICORN_ACCESS_LOG": "false", "UVICORN_LOG_LEVEL": "warning"}
SHORTER = {"[5m]": "[10s]", "[1h]": "[1m]", "for: 1m": "for: 2s", "for: 2m": "for: 4s", "for: 5m": "for: 10s"}
BLACKBOX_IMAGE = "prom/blackbox-exporter:v0.30.0"


class Hooks(BaseHTTPRequestHandler):
    received: dict[str, list[dict]] = {}

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.received.setdefault(self.path.strip("/"), []).append(body)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def webhook_receiver():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Hooks)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    rules = (LESSON / "prometheus/synthetic-rules.yaml").read_text()
    for old, new in SHORTER.items():
        rules = rules.replace(old, new)
    rules_file = tmp_path_factory.mktemp("rules") / "synthetic-rules.yaml"
    rules_file.write_text(rules)
    with webhook_receiver() as hook_port, \
            serve_python("slo_synthetic.target:app", cwd=LESSON / "python", env=QUIET) as target:
        am_config = tmp_path_factory.mktemp("amcfg") / "alertmanager.yml"
        am_config.write_text((LESSON / "alertmanager/alertmanager.yml").read_text()
                             .replace("127.0.0.1:9095", f"127.0.0.1:{hook_port}"))
        env = {**QUIET, "TARGET_URL": target, "PROBE_INTERVAL_S": "0.5"}
        with serve_python("slo_synthetic.prober:app", cwd=LESSON / "python", env=env) as prober, \
                alertmanager(am_config, tmp_path_factory.mktemp("am")) as am:
            scrape = {"prober": prober.removeprefix("http://")}
            with prometheus(tmp_path_factory.mktemp("prom"), scrape, [rules_file], alertmanager=am) as prom:
                wait_targets_up(prom)
                yield {"target": target, "prober": prober, "prom": prom, "am": f"http://{am}"}


def test_a_broken_health_check_pages_the_orders_team_and_the_incident_channel(stack):
    Hooks.received.clear()
    assert http("PUT", f"{stack['target']}/chaos", {"mode": "down"})[0] == 200
    try:
        alert = wait_alert(stack["prom"], "SyntheticCheckFailing", timeout=60)
        assert alert["labels"]["check"] in ("orders-health", "orders-journey")
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and not {"orders-pager", "incident-channel"} <= set(Hooks.received):
            time.sleep(0.5)
        assert {"orders-pager", "incident-channel"} <= set(Hooks.received), Hooks.received.keys()
        page = Hooks.received["orders-pager"][0]
        assert page["status"] == "firing" and page["commonLabels"]["team"] == "orders"
        assert page["commonLabels"]["alertname"] == "SyntheticCheckFailing"
        assert "observability-pager" not in Hooks.received
    finally:
        http("PUT", f"{stack['target']}/chaos", {"mode": "ok"})


def test_the_prober_sli_reflects_the_outage(stack):
    _, results = http("GET", f"{stack['prober']}/results")
    assert set(results) == {"orders-health", "orders-journey"}
    status, text = http("GET", f"{stack['prober']}/metrics")
    assert status == 200 and 'synthetic_probe_failures_total{check="orders-health",reason="unexpected_status"}' in text


def _post_alert(am, labels):
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    assert http("POST", f"{am}/api/v2/alerts", [{"labels": labels, "startsAt": now}])[0] == 200


def test_a_dead_prober_inhibits_the_synthetic_alerts_it_can_no_longer_evaluate(stack):
    am = stack["am"]
    run = uuid.uuid4().hex[:6]
    _post_alert(am, {"alertname": "ProberDown", "severity": "page", "team": "observability", "run": run})
    _post_alert(am, {"alertname": "SyntheticSLOFastBurn", "severity": "page", "team": "orders",
                     "check": "orders-journey", "run": run})
    deadline, state = time.monotonic() + 30, {}
    while time.monotonic() < deadline:
        _, alerts = http("GET", f"{am}/api/v2/alerts?filter=run%3D%22{run}%22")
        state = {a["labels"]["alertname"]: a["status"] for a in alerts}
        if state.get("SyntheticSLOFastBurn", {}).get("inhibitedBy"):
            break
        time.sleep(0.5)
    assert state["SyntheticSLOFastBurn"]["state"] == "suppressed" and state["SyntheticSLOFastBurn"]["inhibitedBy"]
    assert state["ProberDown"]["state"] == "active"


def test_our_prober_and_the_blackbox_exporter_agree(stack):
    target = stack["target"]
    cfg = LESSON / "blackbox"
    port = free_port()
    name = f"slo-blackbox-{uuid.uuid4().hex[:6]}"
    sh(["docker", "run", "-d", "--name", name, "--network", "host", "-v", f"{cfg}:/config:ro", BLACKBOX_IMAGE,
        "--config.file=/config/blackbox.yml", f"--web.listen-address=127.0.0.1:{port}"])
    try:
        wait_http(f"http://127.0.0.1:{port}/-/healthy", timeout=60)
        for mode, expected in (("ok", "1"), ("down", "0"), ("wrong_body", "0")):
            http("PUT", f"{target}/chaos", {"mode": mode})
            _, theirs = wait_http(f"http://127.0.0.1:{port}/probe?module=http_2xx&target={target}/healthz", timeout=10)
            _, ours = wait_http(f"{stack['prober']}/probe?target=orders-health", timeout=10)
            for text in (theirs, ours):
                assert f"probe_success {expected}" in text, (mode, text[-500:])
                assert "probe_duration_seconds" in text and "probe_http_status_code" in text
    except Exception:
        print(docker_logs(name)[-2000:])
        raise
    finally:
        http("PUT", f"{target}/chaos", {"mode": "ok"})
        sh(["docker", "rm", "-f", name], check=False)
