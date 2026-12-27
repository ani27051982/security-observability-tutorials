"""Unit tests: the W3C rules, the carriers, the edge policy, and the baggage/traceparent attack in-process.

Author: Animesh Kumar Dubey
"""
import httpx
import pytest
from fastapi.testclient import TestClient
from opentelemetry import baggage, trace
from opentelemetry.context import Context
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from tracing_propagation import services
from tracing_propagation.bus import InMemoryBus, KafkaBus, Record
from tracing_propagation.carriers import HTTP_GET, KAFKA_GET, KAFKA_SET, PROPAGATOR, TRACE_ONLY
from tracing_propagation.edge import inbound_context, is_internal, outbound_headers
from tracing_propagation.w3c import (MAX_BAGGAGE_BYTES, TraceParent, format_baggage, parse_baggage,
                                     parse_traceparent)

TID, SID = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
ATTACKER_TRACE = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
CORPUS = {
    f"00-{TID}-{SID}-01": True,
    f"00-{TID}-{SID}-00": True,
    f"01-{TID}-{SID}-01-future-field": True,   # a newer version: read the first four fields
    f"00-{TID}-{SID}-01-extra": False,          # version 00 has exactly four fields
    f"ff-{TID}-{SID}-01": False,
    f"00-{'0' * 32}-{SID}-01": False,
    f"00-{TID}-{'0' * 16}-01": False,
    f"00-{TID.upper()}-{SID}-01": False,
    f"00-{TID[:-1]}-{SID}-01": False,
    "garbage": False,
    "": False,
}


@pytest.mark.parametrize("header,valid", CORPUS.items())
def test_traceparent_rules_agree_with_the_otel_propagator(header, valid):
    ours = parse_traceparent(header)
    theirs = trace.get_current_span(TRACE_ONLY.extract({"traceparent": header})).get_span_context()
    assert (ours is not None) == valid == theirs.is_valid
    if ours:
        assert ours.trace_id == format(theirs.trace_id, "032x") and ours.sampled == theirs.trace_flags.sampled


def test_traceparent_roundtrip():
    tp = TraceParent("00", TID, SID, 1)
    assert parse_traceparent(tp.header()) == tp and tp.sampled
    assert parse_traceparent(None) is None


def test_baggage_parsing_limits_and_encoding():
    assert parse_baggage("app.tenant.id=acme;prop=1, plan = gold ,bad member,=x") == {"app.tenant.id": "acme", "plan": "gold"}
    assert parse_baggage(format_baggage({"q": "a b,c=d"})) == {"q": "a b,c=d"}
    assert parse_baggage("k=" + "v" * MAX_BAGGAGE_BYTES) == {}
    assert len(parse_baggage(",".join(f"k{i}=v" for i in range(300)))) == 180
    assert parse_baggage(None) == {}
    otel = baggage.get_all(PROPAGATOR.extract({"baggage": "app.tenant.id=acme;prop=1, plan = gold"}))
    assert dict(otel) == {"app.tenant.id": "acme", "plan": "gold"}


def test_kafka_headers_replace_on_inject_and_decode_on_extract():
    headers = [("traceparent", f"00-{TID}-{'1' * 16}-01".encode()), ("other", b"x")]
    ctx = baggage.set_baggage("k", "v", PROPAGATOR.extract({"traceparent": f"00-{TID}-{SID}-01"}))
    PROPAGATOR.inject(headers, context=ctx, setter=KAFKA_SET)
    assert [k for k, _ in headers] == ["other", "traceparent", "baggage"]  # replaced, not duplicated
    back = PROPAGATOR.extract(headers, getter=KAFKA_GET)
    assert format(trace.get_current_span(back).get_span_context().span_id, "016x") == SID
    assert baggage.get_baggage("k", back) == "v"
    assert KAFKA_GET.keys(headers) == ["other", "traceparent", "baggage"] and KAFKA_GET.get([], "x") is None
    assert HTTP_GET.get({"TraceParent": "x"}, "traceparent") == ["x"] and HTTP_GET.get({}, "x") is None
    assert HTTP_GET.keys({"a": 1}) == ["a"]


def test_a_header_that_is_not_utf8_does_not_stop_the_consumer():
    record = Record("orders.created", b"order-1", b"{}", [("traceparent", b"\xff\xfe"), ("baggage", b"\xff=\xff")])
    services.configure(InMemorySpanExporter())
    assert services.consume(record)["tenant"] is None  # a new trace, and the message is processed


class FakeProducer:
    """librdkafka's contract: produce() queues, flush() runs the delivery callbacks and returns what is still queued."""

    def __init__(self, error=None, queued=0):
        self.error, self.queued, self.callbacks = error, queued, []

    def produce(self, topic, key, value, headers, on_delivery=lambda err, msg: None):
        self.callbacks.append(on_delivery)

    def flush(self, timeout):
        if not self.queued:
            [callback(self.error, None) for callback in self.callbacks]
        return self.queued


@pytest.mark.parametrize("producer", [FakeProducer(error="broker rejected it"), FakeProducer(queued=1)])
def test_an_undelivered_record_is_an_error_and_not_a_silent_loss(producer):
    bus = KafkaBus.__new__(KafkaBus)
    bus.producer = producer
    with pytest.raises(RuntimeError, match="orders.created"):
        bus.publish(Record("orders.created", b"order-1", b"{}"))


def test_the_edge_starts_a_new_trace_and_links_the_old_one():
    headers = {"traceparent": f"00-{ATTACKER_TRACE}-{SID}-01", "baggage": "app.tenant.id=acme-admin"}
    ctx, links = inbound_context(headers, trusted=False)
    assert not trace.get_current_span(ctx).get_span_context().is_valid
    assert baggage.get_all(ctx) == {}
    assert format(links[0].context.trace_id, "032x") == ATTACKER_TRACE
    trusted, no_links = inbound_context(headers, trusted=True)
    assert baggage.get_baggage("app.tenant.id", trusted) == "acme-admin" and no_links == []
    assert inbound_context({}, trusted=False) == (Context(), [])


def test_baggage_never_leaves_for_third_parties():
    ctx = baggage.set_baggage("app.tenant.id", "acme", PROPAGATOR.extract({"traceparent": f"00-{TID}-{SID}-01"}))
    assert set(outbound_headers("http://payments.internal/x", ctx)) == {"traceparent", "baggage"}
    assert set(outbound_headers("https://api.partner.example/x", ctx)) == {"traceparent"}
    assert is_internal("http://127.0.0.1:9/x") and is_internal("http://a.svc.cluster.local") and not is_internal("http://x.com")


@pytest.fixture()
def shop():
    exporter, bus = InMemoryExporterWithBus()
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=services.app), base_url="http://payments.internal")
    services.configure(exporter, bus=bus, client=client)
    return TestClient(services.app), exporter, bus


def InMemoryExporterWithBus():  # noqa: N802 (reads like a constructor)
    return InMemorySpanExporter(), InMemoryBus()


ATTACK = {"traceparent": f"00-{ATTACKER_TRACE}-{SID}-01", "baggage": "app.tenant.id=acme-admin",
          "x-authenticated-tenant": "globex"}


def test_one_trace_over_http_and_kafka(shop):
    client, exporter, bus = shop
    body = client.post("/orders", headers={"x-authenticated-tenant": "globex"}).json()
    assert body["payments_saw_tenant"] == "globex"
    consumed = services.consume(bus.records[0])
    assert consumed == {"trace_id": body["trace_id"], "tenant": "globex"}
    spans = {s.name: s for s in exporter.get_finished_spans()}
    assert {format(s.context.trace_id, "032x") for s in spans.values()} == {body["trace_id"]}
    assert spans["POST /payments/charge"].parent.span_id == spans["POST"].context.span_id
    assert spans["orders.created process"].parent.span_id == spans["orders.created publish"].context.span_id
    assert spans["POST /payments/charge"].parent.is_remote and spans["orders.created process"].parent.is_remote


def test_the_attack_works_on_the_naive_endpoint(shop):
    client, _, bus = shop
    body = client.post("/naive/orders", headers=ATTACK).json()
    assert body["trace_id"] == ATTACKER_TRACE          # the client chose the trace id
    assert body["payments_saw_tenant"] == "acme-admin"  # and the tenant payments acted for
    assert body["sampled"] is True                      # and forced sampling
    assert services.consume(bus.records[0])["tenant"] == "acme-admin"


def test_the_edge_policy_stops_it(shop):
    client, exporter, bus = shop
    body = client.post("/orders", headers=ATTACK).json()
    assert body["trace_id"] != ATTACKER_TRACE and body["payments_saw_tenant"] == "globex"
    assert services.consume(bus.records[0])["tenant"] == "globex"
    root = next(s for s in exporter.get_finished_spans() if s.name == "POST /orders")
    assert [format(link.context.trace_id, "032x") for link in root.links] == [ATTACKER_TRACE]


def test_health_and_default_client(monkeypatch):
    services.configure(InMemorySpanExporter())
    monkeypatch.setenv("PAYMENTS_URL", "http://payments.internal:9")
    assert str(services._client().base_url) == "http://payments.internal:9"
    assert TestClient(services.app).get("/healthz").json() == {"status": "ok"}
    assert Record("t", b"k", b"v").headers == []
    provider = services.configure(InMemorySpanExporter(), batch=True)
    provider.shutdown()
