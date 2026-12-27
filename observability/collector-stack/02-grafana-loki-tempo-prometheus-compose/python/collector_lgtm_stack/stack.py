"""Checks for the Compose stack, run before anything starts: what a reviewer would catch, as code.

Author: Animesh Kumar Dubey

* every image has an exact tag (``3.1.2``, or a digest; no ``latest``, ``main`` or ``3``): the stack you test is the
  stack you run next month;
* every published port is bound to 127.0.0.1: Tempo, Loki and Prometheus have no authentication,
  so ``"3200:3200"`` (all interfaces) hands every trace to anyone on the network;
* Grafana keeps anonymous access off, and its admin password is the labelled demo value
  (with none set, Grafana's own default is admin / admin);
* every mounted config file exists;
* every datasource link (exemplar -> Tempo, trace -> Loki, log -> Tempo) points at a provisioned uid;
* every Collector exporter sends to a service that exists in the Compose file.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml

DEMO_PASSWORD = "dev-only-not-a-secret"
PINNED = re.compile(r"(:v?\d+\.\d+\.\d+[\w.-]*|@sha256:[0-9a-f]{64})$")


def load(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def lint_compose(compose: dict, base: Path) -> list[str]:
    findings = []
    for name, svc in sorted(compose.get("services", {}).items()):
        image = svc.get("image", "")
        if not PINNED.search(image):
            findings.append(f"{name}: image {image!r} is not pinned to a release tag")
        for port in svc.get("ports", []):
            if not str(port).startswith("127.0.0.1:"):
                findings.append(f"{name}: port {port!r} is published on every interface")
        for vol in svc.get("volumes", []):
            src = str(vol).split(":")[0]
            if src.startswith(".") and not (base / src).exists():
                findings.append(f"{name}: mounted file {src} does not exist")
        env = svc.get("environment", {}) or {}
        if "grafana/grafana" in image:
            if str(env.get("GF_AUTH_ANONYMOUS_ENABLED", "false")).lower() != "false":
                findings.append(f"{name}: anonymous access is enabled")
            if env.get("GF_SECURITY_ADMIN_PASSWORD") != DEMO_PASSWORD:
                findings.append(f"{name}: admin password is not the labelled demo value")
    return findings


def datasource_links(datasources: dict) -> list[tuple[str, str, str]]:
    """(from uid, link kind, to uid) for every cross-datasource link."""
    links = []
    for ds in datasources.get("datasources", []):
        data = ds.get("jsonData", {}) or {}
        for ex in data.get("exemplarTraceIdDestinations", []):
            links.append((ds["uid"], "exemplar", ex["datasourceUid"]))
        for key in ("tracesToLogsV2", "tracesToMetrics", "serviceMap"):
            if key in data:
                links.append((ds["uid"], key, data[key]["datasourceUid"]))
        for field in data.get("derivedFields", []):
            links.append((ds["uid"], "derivedField", field["datasourceUid"]))
    return links


def lint_datasources(datasources: dict) -> list[str]:
    uids = {ds["uid"] for ds in datasources.get("datasources", [])}
    return [f"{src}: {kind} points at unknown datasource {dst}" for src, kind, dst in datasource_links(datasources)
            if dst not in uids]


def lint_collector_targets(collector: dict, compose: dict) -> list[str]:
    services = set(compose.get("services", {}))
    findings = []
    for name, cfg in sorted((collector.get("exporters") or {}).items()):
        endpoint = (cfg or {}).get("endpoint")
        if endpoint:
            host = urlsplit(endpoint if "://" in endpoint else f"http://{endpoint}").hostname
            if host not in services:
                findings.append(f"exporter {name} sends to {host}, which is not a service in the stack")
    return findings


def lint_stack(base: Path) -> list[str]:
    compose = load(base / "compose.yaml")
    return (lint_compose(compose, base) + lint_datasources(load(base / "configs/grafana/datasources.yaml"))
            + lint_collector_targets(load(base / "configs/otelcol.yaml"), compose))
