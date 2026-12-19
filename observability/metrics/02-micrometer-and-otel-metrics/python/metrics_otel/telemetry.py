"""The checkout service's instruments with the OpenTelemetry metrics API, and the provider that exports them.

Author: Animesh Kumar Dubey

Five instrument kinds, named and united the OpenTelemetry way (semantic conventions where one exists):

| instrument | kind | unit |
|---|---|---|
| ``http.server.request.duration`` | histogram | ``s`` |
| ``orders.placed`` | counter | ``{order}`` |
| ``orders.in_flight`` | up-down counter | ``{order}`` |
| ``network.io`` | counter | ``By`` |
| ``queue.utilization`` | observable gauge | ``1`` |

``make_provider`` exports over OTLP/HTTP to any endpoint (the Collector, or Prometheus 3's own OTLP receiver)
with cumulative temporality, which is what Prometheus needs; ``delta=True`` asks for delta temporality,
which a plain Prometheus drops.
"""

from __future__ import annotations

from dataclasses import dataclass

from opentelemetry.metrics import CallbackOptions, Meter, Observation
from opentelemetry.sdk.metrics import Counter, Histogram, MeterProvider
from opentelemetry.sdk.metrics.export import AggregationTemporality, MetricReader, PeriodicExportingMetricReader
from opentelemetry.sdk.resources import Resource

INSTRUMENTS = [
    ("http.server.request.duration", "histogram", "s"),
    ("orders.placed", "counter", "{order}"),
    ("orders.in_flight", "updowncounter", "{order}"),
    ("network.io", "counter", "By"),
    ("queue.utilization", "gauge", "1"),
]


@dataclass
class Instruments:
    duration: object
    placed: object
    in_flight: object
    network: object
    queue_depth: list[float]


def instruments(meter: Meter, queue_capacity: int = 100) -> Instruments:
    queue = [0.0]

    def utilization(_options: CallbackOptions):
        yield Observation(queue[0] / queue_capacity)

    meter.create_observable_gauge("queue.utilization", [utilization], unit="1", description="Queue fill level")
    return Instruments(
        duration=meter.create_histogram("http.server.request.duration", unit="s", description="Server request time",
                                         explicit_bucket_boundaries_advisory=[0.005, 0.01, 0.025, 0.05, 0.075, 0.1,
                                                                              0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10]),
        placed=meter.create_counter("orders.placed", unit="{order}", description="Orders placed"),
        in_flight=meter.create_up_down_counter("orders.in_flight", unit="{order}", description="Orders being placed"),
        network=meter.create_counter("network.io", unit="By", description="Bytes received"),
        queue_depth=queue,
    )


def make_provider(service: str, reader: MetricReader | None = None, endpoint: str | None = None,
                  interval_ms: int = 1000, delta: bool = False) -> MeterProvider:
    readers = [reader] if reader else []
    if endpoint:
        from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter

        temporality = {Counter: AggregationTemporality.DELTA, Histogram: AggregationTemporality.DELTA} if delta else None
        readers.append(PeriodicExportingMetricReader(
            OTLPMetricExporter(endpoint=endpoint, preferred_temporality=temporality), export_interval_millis=interval_ms))
    return MeterProvider(metric_readers=readers, resource=Resource.create({"service.name": service,
                                                                           "deployment.environment.name": "test"}))
