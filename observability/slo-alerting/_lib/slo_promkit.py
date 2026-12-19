"""Test helpers for the SLO lessons: Prometheus and Alertmanager in Docker, next to apps on the host.

Author: Animesh Kumar Dubey

The containers use the host network, so they reach apps started with ``serve_python`` on
127.0.0.1 and listen on a free 127.0.0.1 port themselves. Every container is named
``slo-...`` and removed afterwards.
"""

from __future__ import annotations

import contextlib
import json
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Iterator

import yaml
from testkit import docker_logs, free_port, need, sh, wait_http

PROMETHEUS_IMAGE = "prom/prometheus:v3.17.0"
ALERTMANAGER_IMAGE = "prom/alertmanager:v0.35.1"


@contextlib.contextmanager
def prometheus(workdir: Path, scrape: dict[str, str], rule_files: list[Path] = (), interval: str = "1s",
               alertmanager: str | None = None, extra_args: list[str] = ()) -> Iterator[str]:
    """Run Prometheus scraping ``{job: "127.0.0.1:port"}``; yield its base URL."""
    need("docker")
    workdir.mkdir(parents=True, exist_ok=True)
    names = []
    for i, f in enumerate(rule_files):
        target = workdir / f"rules-{i}.yaml"
        target.write_text(Path(f).read_text(encoding="utf-8"), encoding="utf-8")
        names.append(f"/etc/prometheus/{target.name}")
    config = {
        "global": {"scrape_interval": interval, "evaluation_interval": interval},
        "rule_files": names,
        "scrape_configs": [{"job_name": job, "static_configs": [{"targets": [addr]}]} for job, addr in scrape.items()],
    }
    if alertmanager:
        config["alerting"] = {"alertmanagers": [{"static_configs": [{"targets": [alertmanager]}]}]}
    (workdir / "prometheus.yml").write_text(yaml.safe_dump(config), encoding="utf-8")
    workdir.chmod(0o755)
    for p in workdir.iterdir():
        p.chmod(0o644)
    port = free_port()
    name = f"slo-prom-{uuid.uuid4().hex[:6]}"
    sh(["docker", "run", "-d", "--name", name, "--network", "host", "-v", f"{workdir}:/etc/prometheus:ro",
        PROMETHEUS_IMAGE, "--config.file=/etc/prometheus/prometheus.yml", f"--web.listen-address=127.0.0.1:{port}",
        "--storage.tsdb.path=/prometheus", *extra_args])
    base = f"http://127.0.0.1:{port}"
    try:
        wait_http(base + "/-/ready", timeout=60)
        yield base
    except Exception:
        print(docker_logs(name)[-3000:])
        raise
    finally:
        sh(["docker", "rm", "-f", name], check=False)


@contextlib.contextmanager
def alertmanager(config_file: Path, workdir: Path) -> Iterator[str]:
    """Run Alertmanager with ``config_file``; yield "127.0.0.1:port" (its API is http://<that>)."""
    need("docker")
    workdir.mkdir(parents=True, exist_ok=True)
    (workdir / "alertmanager.yml").write_text(config_file.read_text(encoding="utf-8"), encoding="utf-8")
    workdir.chmod(0o755)
    (workdir / "alertmanager.yml").chmod(0o644)
    port, cluster = free_port(), free_port()
    name = f"slo-am-{uuid.uuid4().hex[:6]}"
    sh(["docker", "run", "-d", "--name", name, "--network", "host", "-v", f"{workdir}:/etc/alertmanager:ro",
        ALERTMANAGER_IMAGE, "--config.file=/etc/alertmanager/alertmanager.yml",
        f"--web.listen-address=127.0.0.1:{port}", f"--cluster.listen-address=127.0.0.1:{cluster}",
        "--storage.path=/alertmanager"])
    try:
        wait_http(f"http://127.0.0.1:{port}/-/ready", timeout=60)
        yield f"127.0.0.1:{port}"
    except Exception:
        print(docker_logs(name)[-3000:])
        raise
    finally:
        sh(["docker", "rm", "-f", name], check=False)


def query(base: str, promql: str) -> list[dict]:
    _, body = wait_http(f"{base}/api/v1/query?query={urllib.parse.quote(promql)}", timeout=10)
    return json.loads(body)["data"]["result"]


def scalar(base: str, promql: str) -> float | None:
    result = query(base, promql)
    return float(result[0]["value"][1]) if result else None


def wait_value(base: str, promql: str, ok, timeout: float = 60) -> float:
    """Poll ``promql`` until ``ok(value)``; return the value."""
    deadline, last = time.monotonic() + timeout, None
    while time.monotonic() < deadline:
        last = scalar(base, promql)
        if last is not None and ok(last):
            return last
        time.sleep(0.5)
    raise AssertionError(f"{promql} never satisfied the check in {timeout}s (last value {last})")


def alerts(base: str) -> list[dict]:
    _, body = wait_http(f"{base}/api/v1/alerts", timeout=10)
    return json.loads(body)["data"]["alerts"]


def wait_alert(base: str, name: str, state: str = "firing", timeout: float = 90) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for a in alerts(base):
            if a["labels"].get("alertname") == name and a["state"] == state:
                return a
        time.sleep(0.5)
    raise AssertionError(f"alert {name} not {state} within {timeout}s; alerts now: {alerts(base)}")


def wait_targets_up(base: str, timeout: float = 60) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        _, body = wait_http(f"{base}/api/v1/targets", timeout=10)
        active = json.loads(body)["data"]["activeTargets"]
        if active and all(t["health"] == "up" for t in active):
            return
        time.sleep(0.5)
    raise AssertionError(f"targets not up: {body}")
