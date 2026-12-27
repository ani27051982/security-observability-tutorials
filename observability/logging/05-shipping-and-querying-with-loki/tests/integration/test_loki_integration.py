"""Integration: checkout-py and checkout-java write JSON files, the Collector ships them to Loki, LogQL finds them.

Author: Animesh Kumar Dubey

One Docker network holds Loki 3.7 (alias ``loki``) and the Collector, which tails a host folder mounted at
/logs. The Python app runs under uvicorn and the Java app as its jar, both writing into that folder.
"""
import os
import urllib.parse
import uuid
from pathlib import Path

import pytest
from logging_testlib import run_jar, wait_until
from logs_loki import logql
from logs_loki.loki import Loki
from testkit import free_port, http, need, serve_python, sh, wait_http

LESSON = Path(__file__).resolve().parents[2]
LOKI_IMAGE, COLLECTOR_IMAGE = "grafana/loki:3.7.11", "otel/opentelemetry-collector-contrib:0.167.0"
ATTACK = 'x" or customer_id=~".+'


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    need("docker")
    logs = tmp_path_factory.mktemp("logs")
    os.chmod(logs, 0o755)
    tag = uuid.uuid4().hex[:6]
    net, loki, col, port = f"logging-05-{tag}", f"logging-05-loki-{tag}", f"logging-05-col-{tag}", free_port()
    sh(["docker", "network", "create", net])
    try:
        sh(["docker", "run", "-d", "--name", loki, "--network", net, "--network-alias", "loki",
            "-p", f"127.0.0.1:{port}:3100", LOKI_IMAGE])
        sh(["docker", "run", "-d", "--name", col, "--network", net, "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{LESSON / 'collector'}:/cfg:ro", "-v", f"{logs}:/logs:ro", COLLECTOR_IMAGE,
            "--config=/cfg/collector.yaml"])
        wait_http(f"http://127.0.0.1:{port}/ready", timeout=120)
        yield {"loki": f"http://127.0.0.1:{port}", "logs": logs}
    finally:
        sh(["docker", "rm", "-f", loki, col], check=False)
        sh(["docker", "network", "rm", net], check=False)


@pytest.fixture(scope="module")
def shipped(stack):
    """Both services handle the same five checkouts (two customers, one failure each), then Loki has them."""
    sent = [("c-1", "o-1", False), ("c-1", "o-2", True), ("c-2", "o-3", False), ("c-2", "o-4", True), ("c-2", "o-5", False)]
    env = {"LOG_FILE": str(stack["logs"] / "py-checkout.log"), "LOKI_URL": stack["loki"]}
    with serve_python("logs_loki.app:app", cwd=LESSON / "python", env=env) as py, \
            run_jar(LESSON / "java", stack["logs"] / "java-stdout.txt",
                    args=[f"--logging.file.name={stack['logs'] / 'java-checkout.log'}"]) as java:
        for customer, order, fail in sent:
            for base in (py, java):
                assert http("GET", f"{base}/checkout?customer={customer}&order_id={order}&fail={str(fail).lower()}")[0] == 200
        loki = Loki(stack["loki"])
        # order_id!="": the jar's file also has Spring's startup lines, which must not count as arrived checkouts
        wait_until(lambda: len(loki.query_range('{service_name=~"checkout-.+"} | order_id!=""')) >= 10, timeout=90,
                   what="10 checkouts in Loki")
        yield {"loki": loki, "py": py}


def test_both_services_are_streams_and_fields_are_not_labels(shipped):
    labels = shipped["loki"].labels()
    assert "service_name" in labels
    assert not {"order_id", "customer_id", "trace_id"} & set(labels)  # structured metadata, not index labels
    per_service = shipped["loki"].query(logql.count_by("service_name", {"service_name": "checkout-py"}, "30m"))
    assert per_service == {"service_name=checkout-py": 5.0}


def test_errors_per_service_by_level(shipped):
    # order_id!="" keeps business events only (the jar's file also has Spring's startup lines)
    q = 'sum by (service_name, detected_level) (count_over_time({service_name=~"checkout-.+"} | order_id!="" [30m]))'
    result = shipped["loki"].query(q)
    for service in ("checkout-py", "checkout-java"):
        assert result[f"detected_level=error,service_name={service}"] == 2.0
        assert result[f"detected_level=info,service_name={service}"] == 3.0


def test_structured_metadata_filters_find_one_order(shipped):
    for service in ("checkout-py", "checkout-java"):
        [line] = shipped["loki"].query_range(logql.logs({"service_name": service}, order_id="o-4"))
        assert line.body == "payment.failed" and line.labels["customer_id"] == "c-2"
        [by_trace] = shipped["loki"].query_range(logql.logs({"service_name": service}, trace_id=line.labels["trace_id"]))
        assert by_trace.labels["order_id"] == "o-4"


def test_logql_injection_reads_other_customers_and_the_escaped_query_does_not(shipped):
    base, attack = shipped["py"], urllib.parse.quote(ATTACK, safe="")
    status, naive = http("GET", f"{base}/orders/{attack}/logs?customer=c-1&safe=false")
    assert status == 200
    assert {line["customer_id"] for line in naive["lines"]} == {"c-1", "c-2"}  # c-1 reads c-2's orders
    status, safe = http("GET", f"{base}/orders/{attack}/logs?customer=c-1")
    assert status == 200 and safe["lines"] == []
    status, own = http("GET", f"{base}/orders/o-2/logs?customer=c-1")
    assert [line["body"] for line in own["lines"]] == ["payment.failed"]
