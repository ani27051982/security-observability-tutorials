"""Three signals from one process: traces, metrics and logs, all over OTLP to one Collector endpoint.

Author: Animesh Kumar Dubey

The three providers share one Resource, so ``service.name`` is the join key everywhere: a Tempo
service, a Prometheus label (``promote_resource_attributes`` in prometheus.yaml) and a Loki stream
label. Logs are emitted inside the active span, so every record carries the trace and span id
without the application passing them around: ``OtelLogHandler`` bridges the standard ``logging``
module to the OpenTelemetry logs SDK.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from opentelemetry.logs import SeverityNumber
from opentelemetry.sdk.logs import LoggerProvider
from opentelemetry.sdk.logs.export import BatchLogRecordProcessor, LogRecordExporter, SimpleLogRecordProcessor
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import MetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor, SpanExporter

SEVERITY = {logging.DEBUG: SeverityNumber.DEBUG, logging.INFO: SeverityNumber.INFO,
            logging.WARNING: SeverityNumber.WARN, logging.ERROR: SeverityNumber.ERROR,
            logging.CRITICAL: SeverityNumber.FATAL}


class OtelLogHandler(logging.Handler):
    """A ``logging.Handler`` that emits OpenTelemetry log records in the current trace context."""

    def __init__(self, provider: LoggerProvider) -> None:
        super().__init__()
        self.otel = provider.get_logger("collector_lgtm_stack")

    def emit(self, record: logging.LogRecord) -> None:
        attrs = {"code.function.name": record.funcName, "logger.name": record.name}
        attrs.update(getattr(record, "otel", {}))
        self.otel.emit(body=record.getMessage(), severity_text=record.levelname,
                       severity_number=SEVERITY.get(record.levelno, SeverityNumber.INFO), attributes=attrs)


@dataclass
class Telemetry:
    tracer_provider: TracerProvider
    meter_provider: MeterProvider
    logger_provider: LoggerProvider

    def shutdown(self) -> None:
        self.tracer_provider.shutdown()
        self.meter_provider.shutdown()
        self.logger_provider.shutdown()


def setup(service: str, spans: SpanExporter, metrics: MetricReader, logs: LogRecordExporter,
          batch: bool = False) -> Telemetry:
    resource = Resource.create({"service.name": service, "service.version": "1.0.0"})
    tp = TracerProvider(resource=resource)
    tp.add_span_processor(BatchSpanProcessor(spans, schedule_delay_millis=500) if batch else SimpleSpanProcessor(spans))
    mp = MeterProvider(resource=resource, metric_readers=[metrics])
    lp = LoggerProvider(resource=resource)
    lp.add_log_record_processor(BatchLogRecordProcessor(logs, schedule_delay_millis=500) if batch
                                else SimpleLogRecordProcessor(logs))
    return Telemetry(tp, mp, lp)


def otlp(endpoint: str, service: str, export_interval_ms: int = 2000) -> Telemetry:
    """All three signals to ``endpoint`` (the Collector's OTLP/HTTP port)."""
    from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter
    from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader

    base = endpoint.rstrip("/")
    reader = PeriodicExportingMetricReader(OTLPMetricExporter(endpoint=base + "/v1/metrics"),
                                           export_interval_millis=export_interval_ms)
    return setup(service, OTLPSpanExporter(endpoint=base + "/v1/traces"), reader,
                 OTLPLogExporter(endpoint=base + "/v1/logs"), batch=True)
