"""Integration: one Collector fans a trace out to Jaeger 2.23.0 and Tempo; both query APIs return the same tree.

Author: Animesh Kumar Dubey

``RECORD_FIXTURES=1`` also saves the raw API responses to tests/fixtures/ (used by unit and regression tests).
"""
import json
import os
import time
import uuid
from pathlib import Path

import httpx
import pytest
from testkit import docker_logs, free_port, need, sh, wait_http
from tracing_testlib import collector

from tracing_backends.clients import Jaeger, NotFound, Tempo
from tracing_backends.emit import checkout_trace, otlp
from tracing_backends.model import tree

LESSON = Path(__file__).resolve().parents[2]
FIXTURES = LESSON / "tests" / "fixtures"
JAEGER_IMAGE, TEMPO_IMAGE = "jaegertracing/jaeger:2.23.0", "grafana/tempo:3.1.2"


def until(fn, timeout=60, every=1.0):
    deadline, last = time.monotonic() + timeout, None
    while time.monotonic() < deadline:
        try:
            result = fn()
            if result:
                return result
        except (NotFound, httpx.HTTPError) as e:
            last = e
        time.sleep(every)
    raise AssertionError(f"gave up after {timeout}s: {last}")


@pytest.fixture(scope="module")
def stack():
    need("docker")
    net = f"tracing-06-{uuid.uuid4().hex[:6]}"
    jaeger_name, tempo_name = f"{net}-jaeger", f"{net}-tempo"
    jport, tport = free_port(), free_port()
    sh(["docker", "network", "create", net])
    try:
        sh(["docker", "run", "-d", "--name", jaeger_name, "--network", net, "--network-alias", "jaeger",
            "-p", f"127.0.0.1:{jport}:16686", JAEGER_IMAGE])
        sh(["docker", "run", "-d", "--name", tempo_name, "--network", net, "--network-alias", "tempo",
            "-v", f"{LESSON / 'tempo.yaml'}:/etc/tempo.yaml:ro", "-p", f"127.0.0.1:{tport}:3200",
            TEMPO_IMAGE, "-config.file=/etc/tempo.yaml"])
        try:
            wait_http(f"http://127.0.0.1:{jport}/api/v3/services", timeout=90)
            wait_http(f"http://127.0.0.1:{tport}/ready", timeout=90)
        except AssertionError as e:
            raise AssertionError(f"{e}\n{docker_logs(jaeger_name)[-2000:]}\n{docker_logs(tempo_name)[-2000:]}") from None
        with collector(LESSON / "collector.yaml", name_prefix="tracing-06", network=net) as otelcol:
            yield {"otlp": otelcol["otlp"], "jaeger": f"http://127.0.0.1:{jport}", "tempo": f"http://127.0.0.1:{tport}"}
    finally:
        sh(["docker", "rm", "-f", jaeger_name, tempo_name], check=False)
        sh(["docker", "network", "rm", net], check=False)


@pytest.fixture(scope="module")
def trace_id(stack):
    return checkout_trace(otlp(stack["otlp"]))


def record(name: str, url: str, headers: dict | None = None) -> None:
    if os.environ.get("RECORD_FIXTURES") == "1":
        FIXTURES.mkdir(exist_ok=True)
        body = httpx.get(url, headers=headers, timeout=10).json()
        (FIXTURES / name).write_text(json.dumps(body, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def test_both_backends_return_the_same_tree(stack, trace_id):
    jaeger, tempo = Jaeger(stack["jaeger"]), Tempo(stack["tempo"], tenant="shop")
    from_jaeger = until(lambda: (lambda s: s if len(s) == 4 else None)(jaeger.trace(trace_id)))
    from_tempo = until(lambda: (lambda s: s if len(s) == 4 else None)(tempo.trace(trace_id)))
    assert tree(from_jaeger) == tree(from_tempo) == [
        "frontend: GET /cart/checkout [SERVER] UNSET",
        "  frontend: POST [CLIENT] UNSET",
        "    checkout: POST /checkout [SERVER] ERROR",
        "      payments: charge [SERVER] ERROR",
    ]
    # Jaeger traces its own query API too, so "jaeger" joins the list some time after our first question
    assert set(jaeger.services()) - {"jaeger"} == {"checkout", "frontend", "payments"}
    record("jaeger_trace.json", f"{stack['jaeger']}/api/v3/traces/{trace_id}")
    record("tempo_trace.json", f"{stack['tempo']}/api/v2/traces/{trace_id}", {"X-Scope-OrgID": "shop"})


def test_search_finds_the_failed_checkout(stack, trace_id):
    assert trace_id in until(lambda: Jaeger(stack["jaeger"]).search("payments", {"error": "true"}))
    tempo = Tempo(stack["tempo"], tenant="shop")
    assert trace_id in until(lambda: tempo.search("{ status = error && span.http.response.status_code >= 500 }"),
                             timeout=90, every=3)
    assert trace_id in tempo.search('{ resource.service.name = "payments" && name = "charge" }')


def test_tempo_tenants_separate_but_do_not_authenticate(stack, trace_id):
    assert httpx.get(f"{stack['tempo']}/api/v2/traces/{trace_id}", timeout=10).status_code == 401
    with pytest.raises(NotFound):
        Tempo(stack["tempo"], tenant="other").trace(trace_id)
    # Any caller can claim to be "shop": the header is routing, not identity. Put an auth proxy in front.
    assert len(Tempo(stack["tempo"], tenant="shop").trace(trace_id)) == 4


def test_jaeger_has_no_access_control_at_all(stack, trace_id):
    r = httpx.get(f"{stack['jaeger']}/api/v3/traces/{trace_id}", timeout=10)
    assert r.status_code == 200 and "payments" in r.text
