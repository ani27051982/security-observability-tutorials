"""Load probes.yaml and run one probe: an HTTP check or a scripted user journey.

Author: Animesh Kumar Dubey

A probe never raises: every failure becomes a ``ProbeResult`` with ``success=False`` and a
reason, because "the prober crashed" must never look like "the app is fine".
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import yaml


@dataclass(frozen=True)
class Check:
    name: str
    module: str
    url: str
    options: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Config:
    interval_s: float
    modules: dict
    checks: tuple[Check, ...]

    def check(self, name: str) -> Check:
        for c in self.checks:
            if c.name == name:
                return c
        raise KeyError(name)


@dataclass(frozen=True)
class ProbeResult:
    check: str
    success: bool
    duration_s: float
    status_code: int = 0
    reason: str = ""          # "" when successful; otherwise a short machine-readable reason


def load(path: Path | str, target: str) -> Config:
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    checks = []
    for c in doc["checks"]:
        if c["module"] not in doc["modules"]:
            raise ValueError(f"check {c['name']} uses unknown module {c['module']}")
        extra = {k: v for k, v in c.items() if k not in ("name", "module", "url")}
        checks.append(Check(c["name"], c["module"], c["url"].replace("${TARGET}", target.rstrip("/")), extra))
    return Config(float(doc.get("interval_s", 15)), doc["modules"], tuple(checks))


def _failure(check: Check, start: float, reason: str, status: int = 0) -> ProbeResult:
    return ProbeResult(check.name, False, time.perf_counter() - start, status, reason)


def probe_http(client: httpx.Client, check: Check, module: dict) -> ProbeResult:
    start = time.perf_counter()
    try:
        r = client.request(module.get("method", "GET"), check.url, timeout=module.get("timeout_s", 2))
    except httpx.TimeoutException:
        return _failure(check, start, "timeout")
    except httpx.HTTPError:
        return _failure(check, start, "connection_failed")
    if r.status_code not in module.get("valid_status_codes", [200]):
        return _failure(check, start, "unexpected_status", r.status_code)
    needle = check.options.get("body_must_contain")
    if needle and needle not in r.text.replace(" ", ""):
        return _failure(check, start, "body_mismatch", r.status_code)
    return ProbeResult(check.name, True, time.perf_counter() - start, r.status_code)


def probe_journey(client: httpx.Client, check: Check, module: dict) -> ProbeResult:
    """POST an order, GET it back, and compare. Slow journeys fail too."""
    start = time.perf_counter()
    timeout = module.get("timeout_s", 3)
    try:
        created = client.post(f"{check.url}/orders", json={"sku": "SYNTHETIC-1", "quantity": 1},
                              headers={"X-Synthetic": "true"}, timeout=timeout)
        if created.status_code != 201:
            return _failure(check, start, "create_failed", created.status_code)
        order_id = created.json().get("id")
        read = client.get(f"{check.url}/orders/{order_id}", headers={"X-Synthetic": "true"}, timeout=timeout)
        if read.status_code != 200:
            return _failure(check, start, "read_failed", read.status_code)
        if read.json().get("sku") != "SYNTHETIC-1":
            return _failure(check, start, "body_mismatch", read.status_code)
    except httpx.TimeoutException:
        return _failure(check, start, "timeout")
    except AttributeError:  # valid JSON, but not an object
        return _failure(check, start, "body_mismatch")
    except (httpx.HTTPError, httpx.InvalidURL, ValueError):
        return _failure(check, start, "connection_failed")
    duration = time.perf_counter() - start
    if duration * 1000 > module.get("slow_after_ms", 1e9):
        return ProbeResult(check.name, False, duration, read.status_code, "slow")
    return ProbeResult(check.name, True, duration, read.status_code)


PROBERS = {"http_2xx": probe_http, "journey": probe_journey}


def run(client: httpx.Client, config: Config, check: Check) -> ProbeResult:
    return PROBERS.get(check.module, probe_http)(client, check, config.modules[check.module])
