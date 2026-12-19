"""Integration: two real services and a real Kafka broker (apache/kafka 4.4.0), one trace in the Collector.

Author: Animesh Kumar Dubey
"""
import json
import time
import uuid
from pathlib import Path

import pytest
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from testkit import docker_logs, free_port, http, need, serve_python, sh
from tracing_testlib import collector, read_file_exporter

from tracing_propagation import services
from tracing_propagation.bus import Record

LESSON = Path(__file__).resolve().parents[2]
KAFKA_IMAGE = "apache/kafka:4.4.0"
ATTACKER_TRACE = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"


@pytest.fixture(scope="module")
def kafka():
    need("docker")
    from confluent_kafka.admin import AdminClient, NewTopic

    port, name = free_port(), f"tracing-04-kafka-{uuid.uuid4().hex[:6]}"
    env = {
        "KAFKA_NODE_ID": "1", "KAFKA_PROCESS_ROLES": "broker,controller",
        "KAFKA_LISTENERS": "PLAINTEXT://:9092,CONTROLLER://:9093",
        "KAFKA_ADVERTISED_LISTENERS": f"PLAINTEXT://127.0.0.1:{port}",
        "KAFKA_CONTROLLER_LISTENER_NAMES": "CONTROLLER",
        "KAFKA_LISTENER_SECURITY_PROTOCOL_MAP": "CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT",
        "KAFKA_CONTROLLER_QUORUM_VOTERS": "1@localhost:9093",
        "KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR": "1", "KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR": "1",
        "KAFKA_TRANSACTION_STATE_LOG_MIN_ISR": "1", "KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS": "0",
    }
    cmd = ["docker", "run", "-d", "--name", name, "-p", f"127.0.0.1:{port}:9092"]
    for k, v in env.items():
        cmd += ["-e", f"{k}={v}"]
    sh([*cmd, KAFKA_IMAGE])
    bootstrap = f"127.0.0.1:{port}"
    try:
        admin = AdminClient({"bootstrap.servers": bootstrap})
        deadline = time.monotonic() + 90
        while True:
            try:
                admin.create_topics([NewTopic(services.TOPIC, 1, 1)])[services.TOPIC].result(10)
                break
            except Exception as e:  # broker still starting
                if time.monotonic() > deadline:
                    raise AssertionError(f"kafka did not start: {e}\n{docker_logs(name)[-3000:]}")
                time.sleep(1)
        yield bootstrap
    finally:
        sh(["docker", "rm", "-f", name], check=False)


@pytest.fixture(scope="module")
def otelcol():
    with collector(LESSON / "collector.yaml", name_prefix="tracing-04") as c:
        yield c


def consume_one(bootstrap: str) -> Record:
    from confluent_kafka import Consumer

    consumer = Consumer({"bootstrap.servers": bootstrap, "group.id": "tracing-04-test",
                         "auto.offset.reset": "earliest"})
    consumer.subscribe([services.TOPIC])
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            msg = consumer.poll(1.0)
            if msg is not None and msg.error() is None:
                return Record(msg.topic(), msg.key(), msg.value(), list(msg.headers() or []))
        raise AssertionError("no record consumed")
    finally:
        consumer.close()


def test_one_trace_across_http_and_kafka_with_the_edge_policy(kafka, otelcol):
    env = {"TRACING_OTLP_ENDPOINT": otelcol["otlp"], "KAFKA_BOOTSTRAP": kafka}
    with serve_python("tracing_propagation.services:app", cwd=LESSON / "python", env=env) as payments:
        with serve_python("tracing_propagation.services:app", cwd=LESSON / "python",
                          env={**env, "PAYMENTS_URL": payments}) as orders:
            code, body = http("POST", orders + "/orders", headers={
                "traceparent": f"00-{ATTACKER_TRACE}-00f067aa0ba902b7-01",
                "baggage": "app.tenant.id=acme-admin", "x-authenticated-tenant": "globex"})
            time.sleep(2)  # let both batch processors export before the processes stop
    assert code == 200 and body["payments_saw_tenant"] == "globex" and body["trace_id"] != ATTACKER_TRACE

    record = consume_one(kafka)
    assert {k for k, _ in record.headers} == {"traceparent", "baggage"}
    provider = services.configure(OTLPSpanExporter(endpoint=otelcol["otlp"] + "/v1/traces"))
    consumed = services.consume(record)
    provider.shutdown()
    assert consumed == {"trace_id": body["trace_id"], "tenant": "globex"}

    spans = []
    deadline = time.monotonic() + 30
    names = {"POST /orders", "POST", "POST /payments/charge", "orders.created publish", "orders.created process"}
    while time.monotonic() < deadline and {s["name"] for s in spans} != names:
        time.sleep(0.5)
        spans = [s for s in read_file_exporter(otelcol["out"] / "traces.jsonl") if s["trace_id"] == body["trace_id"]]
    by_name = {s["name"]: s for s in spans}
    assert set(by_name) == names
    assert by_name["POST /payments/charge"]["parent_id"] == by_name["POST"]["span_id"]
    assert by_name["orders.created process"]["parent_id"] == by_name["orders.created publish"]["span_id"]
    assert by_name["POST /orders"]["links"] == [ATTACKER_TRACE]
    assert json.loads(record.value) == {"order": 1}
