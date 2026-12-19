"""Integration: ``docker compose up`` the whole stack, send traffic, and find it in Tempo, Loki, Prometheus and Grafana.

Author: Animesh Kumar Dubey
"""
import time
from pathlib import Path

import httpx
import pytest
from stack_testlib import GRAFANA_AUTH, compose_stack, until
from testkit import http, serve_python

LESSON = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def stack():
    with compose_stack(LESSON / "compose.yaml", prefix="collector-stack-02") as urls:
        yield urls


@pytest.fixture(scope="module")
def traffic(stack):
    with serve_python("collector_lgtm_stack.shop:app", cwd=LESSON / "python",
                      env={"OTLP_ENDPOINT": stack["otlp"]}) as base:
        ids = [http("POST", f"{base}/checkout?delay_ms={d}")[1]["trace_id"] for d in (10, 30, 650)]
        time.sleep(4)  # let the periodic metric reader and the batch processors export
    return ids


def test_traces_reach_tempo(stack, traffic):
    trace = until(lambda: httpx.get(f"{stack['tempo']}/api/v2/traces/{traffic[2]}", timeout=10).json().get("trace"))
    names = [s["name"] for rs in trace["resourceSpans"] for ss in rs["scopeSpans"] for s in ss["spans"]]
    assert sorted(names) == ["POST /checkout", "inventory.reserve"]


def test_logs_reach_loki_with_the_trace_id(stack, traffic):
    def query():
        r = httpx.get(f"{stack['loki']}/loki/api/v1/query_range", timeout=10, params={
            "query": f'{{service_name="checkout"}} | trace_id="{traffic[2]}"', "start": int((time.time() - 900) * 1e9)})
        return r.json()["data"]["result"]
    [stream] = until(query)
    assert stream["stream"]["severity_text"] == "WARNING" and stream["values"][0][1].startswith("slow checkout took")
    assert stream["stream"]["deployment_environment_name"] == "compose"  # added by the Collector


def test_metrics_reach_prometheus(stack, traffic):
    def count():
        r = httpx.get(f"{stack['prometheus']}/api/v1/query", timeout=10,
                      params={"query": 'sum(checkout_duration_seconds_count{service_name="checkout"})'})
        result = r.json()["data"]["result"]
        return result and float(result[0]["value"][1]) >= 3
    assert until(count)


def test_grafana_has_the_three_datasources_and_they_work(stack, traffic):
    assert httpx.get(f"{stack['grafana']}/api/datasources", timeout=10).status_code == 401  # no anonymous access
    for uid in ("prometheus", "tempo", "loki"):
        health = until(lambda: httpx.get(f"{stack['grafana']}/api/datasources/uid/{uid}/health", auth=GRAFANA_AUTH,
                                         timeout=10).json())
        assert health["status"] == "OK", (uid, health)
    proxied = httpx.get(f"{stack['grafana']}/api/datasources/proxy/uid/tempo/api/v2/traces/{traffic[0]}",
                        auth=GRAFANA_AUTH, timeout=10)
    assert proxied.status_code == 200 and "POST /checkout" in proxied.text


def test_only_loopback_ports_are_published(stack):
    from testkit import sh
    out = sh(["docker", "compose", "-p", stack["project"], "-f", str(LESSON / "compose.yaml"), "ps", "--format",
              "{{.Publishers}}"]).stdout
    assert "0.0.0.0" not in out and "127.0.0.1" in out
