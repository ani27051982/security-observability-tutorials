"""Integration: the gateway Collector forwards to a stand-in vendor; what arrives there has no health checks and no secrets.

Author: Animesh Kumar Dubey
"""
import hashlib
import os
import tempfile
import time
import uuid
from pathlib import Path

import pytest
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.trace import SpanKind
from testkit import docker_logs, free_port, need, sh, wait_http

from collector_pipelines.lint import load

LESSON = Path(__file__).resolve().parents[2]
IMAGE = "otel/opentelemetry-collector-contrib:0.167.0"
EMAIL = "ana@shop.example"


def read_spans(path: Path) -> list[dict]:
    import json
    out = []
    if path.exists():
        for line in path.read_text().splitlines():
            for rs in json.loads(line)["resourceSpans"]:
                res = {a["key"]: list(a["value"].values())[0] for a in rs["resource"].get("attributes", [])}
                for ss in rs["scopeSpans"]:
                    for s in ss["spans"]:
                        attrs = {a["key"]: list(a["value"].values())[0] for a in s.get("attributes", [])}
                        out.append({"name": s["name"], "attributes": attrs, "resource": res})
    return out


@pytest.fixture(scope="module")
def gateway():
    need("docker")
    net, out = f"collector-stack-01-{uuid.uuid4().hex[:6]}", Path(tempfile.mkdtemp(prefix="collector-stack-01-"))
    user = ["--user", f"{os.getuid()}:{os.getgid()}"]
    otlp, health, vhealth = free_port(), free_port(), free_port()
    names = [f"{net}-vendor", f"{net}-gateway"]
    sh(["docker", "network", "create", net])
    try:
        sh(["docker", "run", "-d", "--name", names[0], "--network", net, "--network-alias", "vendor", *user,
            "-v", f"{LESSON / 'configs/vendor-sink.yaml'}:/c.yaml:ro", "-v", f"{out}:/out",
            "-p", f"127.0.0.1:{vhealth}:13133", IMAGE, "--config=/c.yaml"])
        sh(["docker", "run", "-d", "--name", names[1], "--network", net, *user,
            "-e", "VENDOR_ENDPOINT=http://vendor:4318", "-e", "VENDOR_TOKEN=Bearer dev-only-not-a-secret",
            "-v", f"{LESSON / 'configs/gateway.yaml'}:/c.yaml:ro", "-v", f"{out}:/out",
            "-p", f"127.0.0.1:{otlp}:4318", "-p", f"127.0.0.1:{health}:13133", IMAGE, "--config=/c.yaml"])
        try:
            wait_http(f"http://127.0.0.1:{vhealth}/", timeout=60)
            wait_http(f"http://127.0.0.1:{health}/", timeout=60)
        except AssertionError as e:
            raise AssertionError(f"{e}\n{docker_logs(names[1])[-3000:]}") from None
        yield {"otlp": f"http://127.0.0.1:{otlp}", "out": out}
    finally:
        sh(["docker", "rm", "-f", *names], check=False)
        sh(["docker", "network", "rm", net], check=False)


def test_the_vendor_receives_only_scrubbed_business_spans(gateway):
    provider = TracerProvider(resource=Resource.create({"service.name": "shop"}))
    provider.add_span_processor(SimpleSpanProcessor(OTLPSpanExporter(endpoint=gateway["otlp"] + "/v1/traces")))
    tracer = provider.get_tracer("collector_pipelines")
    for route in ("/healthz", "/readyz", "/checkout"):
        with tracer.start_as_current_span(f"GET {route}", kind=SpanKind.SERVER, attributes={
                "http.route": route, "http.request.header.authorization": ["Bearer dev-only-not-a-secret"],
                "user.email": EMAIL}):
            pass
    provider.shutdown()

    vendor, archive = [], []
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and not (vendor and archive):  # two exporters, two flushes
        time.sleep(0.5)
        vendor = read_spans(gateway["out"] / "vendor.jsonl")
        archive = read_spans(gateway["out"] / "archive.jsonl")
    [span] = vendor
    assert span["name"] == "GET /checkout"
    assert "http.request.header.authorization" not in span["attributes"]
    assert span["attributes"]["user.email"] == hashlib.sha256(EMAIL.encode()).hexdigest()
    assert span["resource"]["org.collector.tier"] == "gateway"
    assert [s["name"] for s in archive] == ["GET /checkout"]


def test_the_config_under_test_is_the_one_in_the_lesson():
    assert load(LESSON / "configs/gateway.yaml")["exporters"]["otlphttp/vendor"]["endpoint"] == "${env:VENDOR_ENDPOINT}"
