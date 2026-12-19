"""Test helpers shared by the tracing lessons: read OTLP, run a Collector, catch exported spans.

Author: Animesh Kumar Dubey

Nothing here is lesson logic. It is the plumbing the tests use to *look at* spans:

* ``flatten_otlp_json`` turns OTLP/JSON (the Collector's file exporter, Tempo, Jaeger's v3 API)
  into flat span dicts with hex ids, so every test compares the same shape;
* ``OtlpSink`` is a tiny OTLP/HTTP receiver (protobuf) on 127.0.0.1, for processes that export
  over the network (``opentelemetry-instrument``, the Java agent, the Go SDK);
* ``tree`` renders flat spans as an indented tree that is stable enough for golden files;
* ``collector`` runs the pinned Collector image with a config and an output folder.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable, Iterator

from testkit import docker_logs, free_port, need, sh, wait_http

COLLECTOR_IMAGE = "otel/opentelemetry-collector-contrib:0.167.0"
KINDS = {0: "UNSPECIFIED", 1: "INTERNAL", 2: "SERVER", 3: "CLIENT", 4: "PRODUCER", 5: "CONSUMER"}
STATUS = {0: "UNSET", 1: "OK", 2: "ERROR"}


# ---------------------------------------------------------------------------
# OTLP/JSON and OTLP/protobuf -> flat span dicts
# ---------------------------------------------------------------------------
def _hex(value: str | None, size: int) -> str:
    """OTLP/JSON ids are hex by the spec, but some backends (Tempo) return base64."""
    if not value:
        return ""
    if len(value) == size * 2 and all(c in "0123456789abcdefABCDEF" for c in value):
        return value.lower()
    return base64.b64decode(value).hex()


def _any(v: dict) -> Any:
    if not v:
        return None
    key, val = next(iter(v.items()))
    if key == "intValue":
        return int(val)
    if key == "arrayValue":
        return [_any(x) for x in val.get("values", [])]
    if key == "kvlistValue":
        return {kv["key"]: _any(kv.get("value", {})) for kv in val.get("values", [])}
    return val


def _attrs(items: Iterable[dict] | None) -> dict:
    return {kv["key"]: _any(kv.get("value", {})) for kv in items or []}


def _kind(k: Any) -> str:
    if isinstance(k, int):
        return KINDS[k]
    return str(k or "SPAN_KIND_UNSPECIFIED").replace("SPAN_KIND_", "")


def _status(s: dict | None) -> str:
    code = (s or {}).get("code", 0)
    if isinstance(code, int):
        return STATUS[code]
    return str(code).replace("STATUS_CODE_", "")


def flatten_otlp_json(doc: dict) -> list[dict]:
    """Spans of one OTLP/JSON trace document (``resourceSpans`` at the top or under trace/result)."""
    for key in ("trace", "result"):
        if key in doc and isinstance(doc[key], dict):
            doc = doc[key]
    out = []
    for rs in doc.get("resourceSpans", doc.get("batches", [])):
        resource = _attrs(rs.get("resource", {}).get("attributes"))
        for ss in rs.get("scopeSpans", rs.get("instrumentationLibrarySpans", [])):
            scope = ss.get("scope", {}).get("name", "")
            for sp in ss.get("spans", []):
                out.append({
                    "trace_id": _hex(sp.get("traceId"), 16),
                    "span_id": _hex(sp.get("spanId"), 8),
                    "parent_id": _hex(sp.get("parentSpanId"), 8),
                    "name": sp["name"],
                    "kind": _kind(sp.get("kind")),
                    "status": _status(sp.get("status")),
                    "start": int(sp.get("startTimeUnixNano", 0)),
                    "end": int(sp.get("endTimeUnixNano", 0)),
                    "attributes": _attrs(sp.get("attributes")),
                    "events": [{"name": e.get("name"), "attributes": _attrs(e.get("attributes"))}
                               for e in sp.get("events", [])],
                    "links": [_hex(link.get("traceId"), 16) for link in sp.get("links", [])],
                    "resource": resource,
                    "scope": scope,
                })
    return out


def read_file_exporter(path: Path | str) -> list[dict]:
    """Every span the Collector's file exporter wrote (one OTLP/JSON document per line)."""
    p = Path(path)
    if not p.exists():
        return []
    spans = []
    for line in p.read_text(encoding="utf-8").splitlines():
        if line.strip():
            spans.extend(flatten_otlp_json(json.loads(line)))
    return spans


def flatten_otlp_proto(body: bytes) -> list[dict]:
    """Spans of one OTLP/HTTP protobuf request body."""
    from google.protobuf.json_format import MessageToDict
    from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest

    req = ExportTraceServiceRequest()
    req.ParseFromString(body)
    return flatten_otlp_json(MessageToDict(req))


# ---------------------------------------------------------------------------
# A local OTLP/HTTP receiver for processes that export over the network
# ---------------------------------------------------------------------------
class OtlpSink:
    """``with OtlpSink() as sink:`` then point an exporter at ``sink.endpoint``; read ``sink.spans``."""

    def __init__(self) -> None:
        self.spans: list[dict] = []
        self.requests = 0
        self._lock = threading.Lock()
        sink = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 (http.server API)
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                if self.path.endswith("/v1/traces"):
                    spans = flatten_otlp_proto(body)
                    with sink._lock:
                        sink.spans.extend(spans)
                        sink.requests += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/x-protobuf")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: Any) -> None:
                pass

        self.port = free_port()
        self._server = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.endpoint = f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> "OtlpSink":
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self._server.shutdown()
        self._server.server_close()

    def wait_for(self, predicate, timeout: float = 30) -> list[dict]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                snapshot = list(self.spans)
            if predicate(snapshot):
                return snapshot
            time.sleep(0.2)
        raise AssertionError(f"spans never matched; got {[s['name'] for s in self.spans]}")


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------
def tree(spans: list[dict], attrs: Iterable[str] = ()) -> list[str]:
    """Indented ``name [KIND] status`` lines, children ordered by start time, ids left out."""
    keep = tuple(attrs)
    ids = {s["span_id"] for s in spans}
    children: dict[str, list[dict]] = {}
    for s in spans:
        parent = s["parent_id"] if s["parent_id"] in ids else ""
        children.setdefault(parent, []).append(s)
    lines: list[str] = []

    def walk(parent: str, depth: int) -> None:
        for s in sorted(children.get(parent, []), key=lambda x: (x["start"], x["name"])):
            extra = {k: s["attributes"][k] for k in keep if k in s["attributes"]}
            suffix = f" {json.dumps(extra, sort_keys=True)}" if extra else ""
            orphan = " (parent not exported)" if depth == 0 and s["parent_id"] else ""
            lines.append(f"{'  ' * depth}{s['name']} [{s['kind']}] {s['status']}{suffix}{orphan}")
            walk(s["span_id"], depth + 1)

    walk("", 0)
    return lines


# ---------------------------------------------------------------------------
# The Collector in a container
# ---------------------------------------------------------------------------
@contextlib.contextmanager
def collector(config: Path | str, name_prefix: str = "tracing", extra_ports: Iterable[int] = (),
              network: str | None = None) -> Iterator[dict]:
    """Run the pinned Collector with ``config``; its ``/out`` is a host folder the test can read.

    Yields ``{"otlp": "http://127.0.0.1:<port>", "out": Path, "name": str, "ports": {...}}``.
    The config must enable the ``health_check`` extension on 0.0.0.0:13133.
    """
    need("docker")
    out = Path(tempfile.mkdtemp(prefix=f"{name_prefix}-otel-"))
    name = f"{name_prefix}-otelcol-{uuid.uuid4().hex[:6]}"
    ports = {4318: free_port(), 13133: free_port(), **{p: free_port() for p in extra_ports}}
    # Run as the test's own user, so the files the exporter writes (mode 0600) stay readable here.
    cmd = ["docker", "run", "-d", "--name", name, "--user", f"{os.getuid()}:{os.getgid()}",
           "-v", f"{Path(config).resolve()}:/etc/otelcol/config.yaml:ro", "-v", f"{out}:/out"]
    if network:
        cmd += ["--network", network]
    for inner, outer in ports.items():
        cmd += ["-p", f"127.0.0.1:{outer}:{inner}"]
    cmd += [COLLECTOR_IMAGE, "--config=/etc/otelcol/config.yaml"]
    sh(cmd)
    try:
        try:
            wait_http(f"http://127.0.0.1:{ports[13133]}/", timeout=60)
        except AssertionError as e:
            raise AssertionError(f"{e}\n{docker_logs(name)[-3000:]}") from None
        yield {"otlp": f"http://127.0.0.1:{ports[4318]}", "out": out, "name": name, "ports": ports}
    finally:
        sh(["docker", "rm", "-f", name], check=False)


# ---------------------------------------------------------------------------
# A Python app under ``opentelemetry-instrument``
# ---------------------------------------------------------------------------
@contextlib.contextmanager
def instrumented_server(app: str, cwd: Path | str, env: dict, timeout: float = 60) -> Iterator[str]:
    """Start ``opentelemetry-instrument python -m uvicorn <app>`` on a free port; yield its base URL.

    ``INVENTORY_URL`` is set to the server's own address, so an app can call itself over HTTP.
    """
    import shutil
    import subprocess
    import sys

    agent = Path(sys.executable).with_name("opentelemetry-instrument")
    agent_cmd = str(agent) if agent.exists() else (shutil.which("opentelemetry-instrument") or need("opentelemetry-instrument"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen([agent_cmd, sys.executable, "-m", "uvicorn", app, "--host", "127.0.0.1", "--port", str(port)],
                            cwd=cwd, env={**os.environ, "INVENTORY_URL": base, **env}, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        try:
            wait_http(base + "/healthz", timeout=timeout)
        except AssertionError:
            proc.terminate()
            raise AssertionError(f"{app} under the agent did not start:\n{proc.communicate(timeout=10)[0][-3000:]}")
        yield base
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
