"""JSON logs with trace ids and redaction, and the one way to record a security event.

Author: Animesh Kumar Dubey

One line per event: ``ts``, ``level``, ``service``, ``logger``, ``message``, ``trace_id``,
``span_id`` and any fields. A security event is a WARNING on the ``security`` logger with an
``event`` field, a span event on the current span, and a count in ``orders_security_events_total``,
so the same attack shows up in Loki, in Jaeger and in Prometheus.
"""

from __future__ import annotations

import json
import logging
import sys
import time

from opentelemetry import trace

from .redact import redact

SECURITY = logging.getLogger("security")


class JsonFormatter(logging.Formatter):
    def __init__(self, service: str) -> None:
        super().__init__()
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        ctx = trace.get_current_span().get_span_context()
        line = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + f".{int(record.msecs):03d}Z",
            "level": record.levelname,
            "service": self.service,
            "logger": record.name,
            "message": redact(record.getMessage()),
            "trace_id": format(ctx.trace_id, "032x") if ctx.is_valid else "",
            "span_id": format(ctx.span_id, "016x") if ctx.is_valid else "",
        }
        line.update(redact(getattr(record, "fields", {})))
        return json.dumps(line, separators=(",", ":"), default=str)


def setup(service: str, log_file: str = "") -> None:
    root = logging.getLogger()
    for h in list(root.handlers):
        root.removeHandler(h)
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if log_file:
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))
    for h in handlers:
        h.setFormatter(JsonFormatter(service))
        root.addHandler(h)
    root.setLevel(logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)      # its INFO lines repeat every URL it calls


def log(logger: logging.Logger, level: int, message: str, **fields) -> None:
    logger.log(level, message, extra={"fields": fields})


def security_event(event: str, counter=None, **fields) -> None:
    """Log, trace and count one security event (``counter``: the metrics' security counter)."""
    log(SECURITY, logging.WARNING, f"security event {event}", event=event, security=True, **fields)
    span = trace.get_current_span()
    span.add_event(f"security.{event}", {k: str(v) for k, v in redact(fields).items()})
    span.set_attribute("security.event", event)
    if counter is not None:
        counter.labels(event).inc()
