"""Tracing and logging wired together: every log line carries the trace id and span id of the current span.

Author: Animesh Kumar Dubey

The OpenTelemetry SDK keeps the current span in a ``contextvars.ContextVar``. ``add_trace_ids`` is a
structlog processor that reads it at the moment a line is written, so the ids are always the ids of the
span that was active, with nothing to pass around. When there is no valid span (startup, a background
job, or a thread that lost the context) the fields are absent, and the tests count those lines.
"""

from __future__ import annotations

import io
import logging
import os
import sys
from typing import TextIO

import structlog
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter


def add_trace_ids(_logger, _method, event: dict) -> dict:
    """structlog processor: ``trace_id`` (32 hex), ``span_id`` (16 hex), ``trace_sampled``."""
    ctx = trace.get_current_span().get_span_context()
    if ctx.is_valid:
        event["trace_id"] = format(ctx.trace_id, "032x")
        event["span_id"] = format(ctx.span_id, "016x")
        event["trace_sampled"] = ctx.trace_flags.sampled
    return event


def configure_logging(service: str, stream: TextIO | None = None) -> logging.Handler:
    """JSON lines on ``stream`` for structlog and standard-library loggers, with trace ids added."""
    def add_service(_logger, _method, event: dict) -> dict:
        event.setdefault("service", service)
        return event

    pre = [structlog.contextvars.merge_contextvars, structlog.stdlib.add_log_level, structlog.stdlib.add_logger_name,
           structlog.processors.TimeStamper(fmt="iso", utc=True), add_service, add_trace_ids]
    handler = logging.StreamHandler(stream or sys.stdout)
    handler.setFormatter(structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=pre,
        processors=[structlog.stdlib.ProcessorFormatter.remove_processors_meta, structlog.processors.format_exc_info,
                    structlog.processors.JSONRenderer(sort_keys=True)]))
    structlog.configure(processors=[*pre, structlog.stdlib.ProcessorFormatter.wrap_for_formatter],
                        logger_factory=structlog.stdlib.LoggerFactory(),
                        wrapper_class=structlog.stdlib.BoundLogger, cache_logger_on_first_use=False)
    root = logging.getLogger()
    for old in list(root.handlers):
        root.removeHandler(old)
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(name).handlers.clear()
        logging.getLogger(name).setLevel(logging.NOTSET)
        logging.getLogger(name).propagate = True
    logging.getLogger("httpx").setLevel(logging.WARNING)
    return handler


def make_tracer_provider(service: str, exporter: SpanExporter | None = None) -> TracerProvider:
    """A provider for one service. ``exporter`` defaults to OTLP/HTTP when OTEL_EXPORTER_OTLP_ENDPOINT is set."""
    provider = TracerProvider(resource=Resource.create({"service.name": service}))
    if exporter is None and os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        exporter = OTLPSpanExporter()  # reads the endpoint from the environment, adds /v1/traces
    if exporter is not None:
        # Simple (synchronous) export keeps the lesson deterministic; production uses BatchSpanProcessor.
        provider.add_span_processor(SimpleSpanProcessor(exporter))
    return provider


def open_log_stream() -> TextIO | None:
    """stdout, or the file named by LOG_FILE (the integration tests read the real process's lines there)."""
    path = os.environ.get("LOG_FILE")
    return open(path, "a", buffering=1, encoding="utf-8") if path else None


def capture() -> io.StringIO:
    """A fresh in-memory stream, for tests and the regression recording."""
    return io.StringIO()
