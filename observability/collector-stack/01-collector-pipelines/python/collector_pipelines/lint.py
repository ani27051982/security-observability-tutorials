"""Read a Collector config as a graph and check what ``otelcol-contrib validate`` cannot know.

Author: Animesh Kumar Dubey

``validate`` proves the config *loads*: every type exists, every reference is defined, every field
parses. It cannot know your intent. These checks encode it:

=================  ===========================================================================
order              ``memory_limiter`` is the first processor (it must refuse data before anything
                   buffers it); ``batch`` comes after every processor that drops or rewrites data.
egress             a pipeline that exports outside the cluster has a processor that removes data
                   (attributes delete/hash, redaction, transform, filter) before it.
secrets            no literal credential in the file: headers and keys use ``${env:...}``.
tls                no ``insecure_skip_verify`` or ``insecure: true`` on a non-local endpoint.
debug endpoints    ``pprof`` and ``zpages`` bind to localhost (they expose heap dumps and live data).
hygiene            every defined component is used by a pipeline.
=================  ===========================================================================
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml

SECTIONS = ("receivers", "processors", "exporters", "connectors")
SCRUBBERS = ("attributes", "redaction", "transform", "filter")
REWRITERS = SCRUBBERS + ("tail_sampling", "probabilistic_sampler", "resource")
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
ENV_REF = re.compile(r"^((Bearer|Basic) )?\$\{(env:)?[A-Z0-9_]+\}$")
ENV_VAR = re.compile(r"\$\{[^}]*\}")
SECRET_KEY = re.compile(r"(?i)(authorization|api[-_]?key|token|password|secret)")


def load(path: Path | str) -> dict:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}


def ctype(component_id: str) -> str:
    """``otlphttp/vendor`` -> ``otlphttp``."""
    return component_id.split("/", 1)[0]


def pipelines(cfg: dict) -> dict[str, dict]:
    return (cfg.get("service") or {}).get("pipelines") or {}


def render(cfg: dict) -> list[str]:
    out = []
    for name, p in pipelines(cfg).items():
        out.append(f"{name}: {', '.join(p.get('receivers', []))} -> "
                   + "".join(f"{x} -> " for x in p.get("processors", [])) + ", ".join(p.get("exporters", [])))
    return out


def _host(endpoint: str) -> str:
    endpoint = ENV_VAR.sub("envref", str(endpoint))
    host = urlsplit(endpoint if "://" in endpoint else f"tcp://{endpoint}").hostname or ""
    return "${env}" if "envref" in host else host


def is_external(endpoint: str | None) -> bool:
    """Leaves the cluster: a dotted host that is not local, not a cluster service (.svc) and not .internal."""
    if not endpoint:
        return False
    host = _host(endpoint)
    if host == "${env}":
        return True  # configured at deploy time: assume the worst
    return "." in host and host not in LOCAL_HOSTS and not host.endswith((".svc", ".svc.cluster.local", ".internal"))


def _walk_strings(node, path=()):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _walk_strings(v, (*path, str(k)))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk_strings(v, (*path, str(i)))
    elif isinstance(node, str):
        yield path, node


def lint(cfg: dict) -> list[str]:
    findings: list[str] = []
    used: dict[str, set[str]] = {s: set() for s in SECTIONS}
    for name, p in pipelines(cfg).items():
        procs = p.get("processors", [])
        for section in ("receivers", "processors", "exporters"):
            used[section].update(p.get(section, []))
        if procs and "memory_limiter" in map(ctype, procs) and ctype(procs[0]) != "memory_limiter":
            findings.append(f"{name}: memory_limiter must be the first processor, not {procs[0]}")
        if "memory_limiter" not in map(ctype, procs):
            findings.append(f"{name}: no memory_limiter; a traffic spike becomes an out-of-memory kill")
        if "batch" in map(ctype, procs):
            i = list(map(ctype, procs)).index("batch")
            late = [x for x in procs[i + 1:] if ctype(x) in REWRITERS]
            if late:
                findings.append(f"{name}: batch runs before {', '.join(late)}")
        external = [e for e in p.get("exporters", []) if is_external(((cfg.get("exporters") or {}).get(e) or {}).get("endpoint"))]
        if external and not any(ctype(x) in SCRUBBERS for x in procs):
            findings.append(f"{name}: exports outside ({', '.join(external)}) with no processor that removes data")

    for section in ("receivers", "processors", "exporters"):
        for cid in sorted(set(cfg.get(section) or {}) - used[section]):
            findings.append(f"{section[:-1]} {cid} is defined but no pipeline uses it")

    for section in ("exporters", "extensions", "receivers"):
        for cid, conf in sorted((cfg.get(section) or {}).items()):
            for path, value in _walk_strings(conf or {}):
                if SECRET_KEY.search(path[-1]) and not ENV_REF.match(value.strip()):
                    findings.append(f"{cid}: {'.'.join(path)} holds a literal credential; use ${{env:...}}")
            tls = (conf or {}).get("tls") or {}
            if (tls.get("insecure_skip_verify") or tls.get("insecure")) and is_external((conf or {}).get("endpoint")):
                findings.append(f"{cid}: TLS verification is off for {(conf or {}).get('endpoint')}")

    for cid, conf in sorted((cfg.get("extensions") or {}).items()):
        if ctype(cid) in ("pprof", "zpages") and _host((conf or {}).get("endpoint", "localhost")) not in LOCAL_HOSTS:
            findings.append(f"{cid}: listens on {(conf or {}).get('endpoint')}; bind it to 127.0.0.1")
    return findings


if __name__ == "__main__":
    import sys

    for arg in sys.argv[1:]:
        found = lint(load(arg))
        print(f"{arg}: {'ok' if not found else ''}")
        for line in found:
            print(f"  - {line}")
