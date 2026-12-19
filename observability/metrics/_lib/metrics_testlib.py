"""Test-only helpers for the metrics lessons: promtool, a Prometheus server, and a lesson's Spring Boot jar.

Author: Animesh Kumar Dubey

Prometheus runs in a container on the host network (Linux), so it can scrape the lesson apps that the tests
start on 127.0.0.1, and listens on a free port of its own. Lesson logic does not live here.
"""

from __future__ import annotations

import contextlib
import functools
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Iterator

import yaml
from testkit import IN_CI, ROOT, free_port, need, sh, wait_http

PROMETHEUS = "prom/prometheus:v3.17.0"
GRAFANA = "grafana/grafana:13.3.3"


def promtool(*args: str, cwd: Path) -> subprocess.CompletedProcess:
    """Run promtool from PATH, or from the pinned Prometheus image with ``cwd`` mounted at /work."""
    if shutil.which("promtool"):
        return sh(["promtool", *args], cwd=cwd, check=False)
    if shutil.which("docker") and not IN_CI:
        return sh(["docker", "run", "--rm", "-v", f"{cwd}:/work", "-w", "/work", "--entrypoint", "promtool",
                   PROMETHEUS, *args], check=False, timeout=300)
    need("promtool")  # fails in CI (the workflow installs it), skips on a laptop without Docker
    raise AssertionError("unreachable")


class Prometheus:
    def __init__(self, base: str):
        self.base = base

    def query(self, expr: str) -> list[dict]:
        url = f"{self.base}/api/v1/query?{urllib.parse.urlencode({'query': expr})}"
        with urllib.request.urlopen(url, timeout=10) as r:
            data = json.loads(r.read())
        assert data["status"] == "success", data
        return data["data"]["result"]

    def value(self, expr: str) -> float | None:
        result = self.query(expr)
        return float(result[0]["value"][1]) if result else None

    def by(self, expr: str, label: str) -> dict[str, float]:
        return {r["metric"].get(label, ""): float(r["value"][1]) for r in self.query(expr)}

    def get(self, path: str) -> dict:
        with urllib.request.urlopen(self.base + path, timeout=10) as r:
            return json.loads(r.read())

    def wait(self, expr: str, predicate=lambda v: v is not None, timeout: float = 90) -> float | None:
        deadline, last = time.monotonic() + timeout, None
        while time.monotonic() < deadline:
            last = self.value(expr)
            if predicate(last):
                return last
            time.sleep(1)
        raise AssertionError(f"{expr} never satisfied the condition in {timeout}s (last value: {last})")


@contextlib.contextmanager
def prometheus(config: dict, workdir: Path, rules: dict[str, str] | None = None, flags: list[str] | None = None,
               name: str = "metrics") -> Iterator[Prometheus]:
    """Start Prometheus with ``config`` (scrape targets on 127.0.0.1) on the host network."""
    need("docker")
    workdir.mkdir(parents=True, exist_ok=True)
    os.chmod(workdir, 0o755)
    for filename, text in (rules or {}).items():
        (workdir / filename).write_text(text)
        os.chmod(workdir / filename, 0o644)
    (workdir / "prometheus.yml").write_text(yaml.safe_dump(config, sort_keys=False))
    os.chmod(workdir / "prometheus.yml", 0o644)
    port = free_port()
    cname = f"{name}-prom-{uuid.uuid4().hex[:6]}"
    sh(["docker", "run", "-d", "--name", cname, "--network", "host", "-v", f"{workdir}:/etc/prometheus:ro",
        PROMETHEUS, "--config.file=/etc/prometheus/prometheus.yml", f"--web.listen-address=127.0.0.1:{port}",
        "--storage.tsdb.path=/prometheus", *(flags or [])])
    try:
        wait_http(f"http://127.0.0.1:{port}/-/ready", timeout=90)
        yield Prometheus(f"http://127.0.0.1:{port}")
    finally:
        logs = sh(["docker", "logs", cname], check=False)
        if os.environ.get("SHOW_PROMETHEUS_LOGS"):
            print(logs.stdout[-3000:], logs.stderr[-3000:])
        sh(["docker", "rm", "-f", cname], check=False)


def scrape_config(jobs: dict[str, list[str]], interval: str = "1s", **extra) -> dict:
    """A config scraping ``{job: ["127.0.0.1:port", ...]}`` every ``interval``."""
    return {"global": {"scrape_interval": interval, "evaluation_interval": interval},
            "scrape_configs": [{"job_name": job, "static_configs": [{"targets": targets}], **extra.get(job, {})}
                               for job, targets in jobs.items()],
            **({"rule_files": extra["rule_files"]} if "rule_files" in extra else {})}


@functools.cache
def spring_boot_jar(java_dir: str) -> Path:
    need("mvn")
    need("java")
    sh(["mvn", "-B", "-q", "-ntp", "-f", str(ROOT / "java-parent" / "pom.xml"), "install"], timeout=900)
    sh(["mvn", "-B", "-q", "-ntp", "-f", str(Path(java_dir) / "pom.xml"), "-DskipTests", "package"], timeout=900)
    jars = [j for j in (Path(java_dir) / "target").glob("*.jar") if not j.name.endswith("-plain.jar")]
    assert len(jars) == 1, jars
    return jars[0]


@contextlib.contextmanager
def run_jar(java_dir: Path | str, args: list[str] | None = None, health: str = "/actuator/health",
            timeout: float = 120) -> Iterator[tuple[str, int]]:
    """Run the lesson's jar on a free port; yield (base URL, port)."""
    jar = spring_boot_jar(str(java_dir))
    port = free_port()
    out = tempfile.NamedTemporaryFile("w+", suffix=".log", delete=False)  # a pipe nobody reads can fill up
    proc = subprocess.Popen(["java", "-jar", str(jar), f"--server.port={port}", "--server.address=127.0.0.1",
                             *(args or [])], stdout=out, stderr=subprocess.STDOUT, text=True)
    base = f"http://127.0.0.1:{port}"
    try:
        try:
            wait_http(base + health, timeout=timeout)
        except AssertionError:
            proc.terminate()
            proc.wait(timeout=20)
            raise AssertionError(f"jar did not start:\n{Path(out.name).read_text()[-4000:]}") from None
        yield base, port
    finally:
        if proc.poll() is None:
            proc.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=20)
        if proc.poll() is None:
            proc.kill()
        out.close()
        os.unlink(out.name)


def hit(url: str, times: int = 1) -> None:
    for _ in range(times):
        try:
            with urllib.request.urlopen(url, timeout=10) as r:
                r.read()
        except urllib.error.HTTPError:
            pass
