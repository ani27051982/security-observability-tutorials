"""Test helpers for the collector-stack lessons: start the Compose stack on free ports, query its parts.

Author: Animesh Kumar Dubey

Nothing here is lesson logic: it runs ``docker compose`` with a unique project name, waits for
every component, and always tears the stack down (``down -v``).
"""

from __future__ import annotations

import contextlib
import time
import uuid
from pathlib import Path
from typing import Callable, Iterator

from testkit import free_port, need, sh, wait_http

PORT_VARS = ("OTLP_HTTP_PORT", "OTELCOL_HEALTH_PORT", "TEMPO_PORT", "LOKI_PORT", "PROMETHEUS_PORT", "GRAFANA_PORT")
GRAFANA_AUTH = ("admin", "dev-only-not-a-secret")


@contextlib.contextmanager
def compose_stack(compose_file: Path, prefix: str = "collector-stack") -> Iterator[dict]:
    """``docker compose up`` on free ports; yields base URLs for every component."""
    need("docker")
    project = f"{prefix}-{uuid.uuid4().hex[:6]}"
    env = {var: str(free_port()) for var in PORT_VARS}
    base = ["docker", "compose", "-p", project, "-f", str(compose_file)]
    sh([*base, "up", "-d"], env=env, timeout=600)
    urls = {
        "otlp": f"http://127.0.0.1:{env['OTLP_HTTP_PORT']}",
        "tempo": f"http://127.0.0.1:{env['TEMPO_PORT']}",
        "loki": f"http://127.0.0.1:{env['LOKI_PORT']}",
        "prometheus": f"http://127.0.0.1:{env['PROMETHEUS_PORT']}",
        "grafana": f"http://127.0.0.1:{env['GRAFANA_PORT']}",
        "project": project,
    }
    try:
        try:
            wait_http(f"http://127.0.0.1:{env['OTELCOL_HEALTH_PORT']}/", timeout=120)
            wait_http(urls["tempo"] + "/ready", timeout=120)
            wait_http(urls["loki"] + "/ready", timeout=180)
            wait_http(urls["prometheus"] + "/-/ready", timeout=120)
            wait_http(urls["grafana"] + "/api/health", timeout=120)
        except AssertionError as e:
            logs = sh([*base, "logs", "--tail", "40"], check=False, env=env).stdout
            raise AssertionError(f"{e}\n{logs[-6000:]}") from None
        yield urls
    finally:
        sh([*base, "down", "-v", "--remove-orphans"], check=False, env=env, timeout=300)


def until(fn: Callable, timeout: float = 90, every: float = 2.0):
    """Call ``fn`` until it returns something truthy; the last exception is reported on timeout."""
    deadline, last = time.monotonic() + timeout, None
    while time.monotonic() < deadline:
        try:
            result = fn()
            if result:
                return result
        except Exception as e:  # noqa: BLE001 (components still starting)
            last = e
        time.sleep(every)
    raise AssertionError(f"gave up after {timeout}s (last error: {last!r})")
