"""Prometheus text for probe results: per-probe (blackbox exporter names) and prober-wide (the SLI).

Author: Animesh Kumar Dubey

``/probe`` answers with the same metric names as the blackbox exporter, so dashboards and alerts
written for it work unchanged. ``/metrics`` adds what the blackbox exporter does not keep: a
counter of probes by result, which is the success-rate SLI over any window.
"""

from __future__ import annotations

import threading

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest

from .checks import ProbeResult


def probe_text(r: ProbeResult) -> str:
    lines = [
        "# HELP probe_success Displays whether or not the probe was a success",
        "# TYPE probe_success gauge",
        f"probe_success {1 if r.success else 0}",
        "# HELP probe_duration_seconds Returns how long the probe took to complete in seconds",
        "# TYPE probe_duration_seconds gauge",
        f"probe_duration_seconds {r.duration_s:.6f}",
        "# HELP probe_http_status_code Response HTTP status code",
        "# TYPE probe_http_status_code gauge",
        f"probe_http_status_code {r.status_code}",
    ]
    return "\n".join(lines) + "\n"


class ProberMetrics:
    def __init__(self, checks: list[str]) -> None:
        self.registry = CollectorRegistry()
        self.lock = threading.Lock()
        self.probes = Counter("synthetic_probes", "Probes run, by check and result.", ["check", "result"],
                              registry=self.registry)
        self.failures = Counter("synthetic_probe_failures", "Failed probes by reason.", ["check", "reason"],
                                registry=self.registry)
        self.success = Gauge("synthetic_probe_success", "1 if the last probe of the check succeeded.", ["check"],
                             registry=self.registry)
        self.duration = Histogram("synthetic_probe_duration_seconds", "Probe duration.", ["check"],
                                  buckets=(0.05, 0.1, 0.25, 0.5, 1, 2.5, 5), registry=self.registry)
        for c in checks:                       # every series exists at 0 before the first probe
            for result in ("success", "failure"):
                self.probes.labels(c, result)
            self.success.labels(c).set(0)
            self.duration.labels(c)

    def record(self, r: ProbeResult) -> None:
        with self.lock:
            self.probes.labels(r.check, "success" if r.success else "failure").inc()
            if not r.success:
                self.failures.labels(r.check, r.reason).inc()
            self.success.labels(r.check).set(1 if r.success else 0)
            self.duration.labels(r.check).observe(r.duration_s)

    def text(self) -> bytes:
        return generate_latest(self.registry)
