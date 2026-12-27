"""Carriers: how the propagator reads and writes headers on an HTTP request and on a Kafka record.

Author: Animesh Kumar Dubey

HTTP headers are a case-insensitive map of strings. Kafka headers are an ordered *list* of
``(str, bytes)`` pairs that may repeat a key, so the setter must replace, not append (a retried
send would otherwise carry two ``traceparent`` headers and the consumer would pick the first), and
the getter must decode bytes (any bytes: a header that is not UTF-8 must not stop the consumer).
"""

from __future__ import annotations

from typing import Iterable

from opentelemetry.baggage.propagation import W3CBaggagePropagator
from opentelemetry.propagators.composite import CompositePropagator
from opentelemetry.propagators.textmap import Getter, Setter
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

PROPAGATOR = CompositePropagator([TraceContextTextMapPropagator(), W3CBaggagePropagator()])
TRACE_ONLY = TraceContextTextMapPropagator()

KafkaHeaders = list[tuple[str, bytes]]


class KafkaGetter(Getter[KafkaHeaders]):
    def get(self, carrier: KafkaHeaders, key: str) -> list[str] | None:
        values = [v.decode(errors="replace") for k, v in (carrier or []) if k.lower() == key.lower() and v is not None]
        return values[-1:] or None  # the last write wins, as on the producer side

    def keys(self, carrier: KafkaHeaders) -> list[str]:
        return [k for k, _ in carrier or []]


class KafkaSetter(Setter[KafkaHeaders]):
    def set(self, carrier: KafkaHeaders, key: str, value: str) -> None:
        carrier[:] = [(k, v) for k, v in carrier if k.lower() != key.lower()]
        carrier.append((key, value.encode()))


class HeaderGetter(Getter[dict]):
    """Starlette's headers are already case-insensitive; plain dicts are not, so lower both sides."""

    def get(self, carrier, key: str) -> list[str] | None:
        for k in carrier.keys():
            if k.lower() == key.lower():
                return [carrier[k]]
        return None

    def keys(self, carrier) -> Iterable[str]:
        return list(carrier.keys())


KAFKA_GET, KAFKA_SET, HTTP_GET = KafkaGetter(), KafkaSetter(), HeaderGetter()
