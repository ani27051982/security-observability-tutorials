"""One logging pipeline for the whole process: structlog and the standard library both write JSON lines.

Author: Animesh Kumar Dubey

``configure()`` wires three things together:

* structlog loggers (our code) run the shared processors and hand the event dict to the standard
  library, so there is only one handler and one output format;
* standard-library loggers (uvicorn, httpx, any third-party code) go through the same processors via
  ``foreign_pre_chain``, so their lines are JSON too;
* exceptions are rendered into one ``exception`` field instead of a multi-line traceback.

``configure(fmt="text")`` builds the classic ``%(asctime)s %(levelname)s %(message)s`` logger the lesson
compares against.
"""

from __future__ import annotations

import logging
import sys
from datetime import datetime, timezone
from typing import Callable, TextIO

import structlog

Clock = Callable[[], datetime]
TEXT_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def timestamper(clock: Clock) -> structlog.typing.Processor:
    """Add ``timestamp`` in RFC 3339 UTC with milliseconds (``2026-12-19T10:00:00.123Z``)."""

    def add(_logger, _method, event: dict) -> dict:
        event["timestamp"] = clock().astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        return event

    return add


def shared_processors(service: str, clock: Clock) -> list:
    """Processors that run for structlog and for standard-library records alike."""

    def add_service(_logger, _method, event: dict) -> dict:
        event.setdefault("service", service)
        return event

    return [
        structlog.contextvars.merge_contextvars,  # fields bound for the current request
        structlog.stdlib.add_log_level,  # "level": "info"
        structlog.stdlib.add_logger_name,  # "logger": "uvicorn.error"
        timestamper(clock),
        add_service,
    ]


def text_message(_logger, _method, event: dict) -> dict:
    """The classic way: fields pasted into one human sentence, newlines and all."""
    exc_info = event.pop("exc_info", None)
    words = [str(event.pop("event"))] + [f"{k}={v}" for k, v in event.items()]
    return {"msg": " ".join(words), "exc_info": exc_info}


def configure(stream: TextIO | None = None, fmt: str = "json", level: str = "INFO", service: str = "orders",
              clock: Clock = utc_now) -> logging.Handler:
    """Route every logger in the process to one handler on ``stream``; return that handler."""
    stream = stream or sys.stdout
    handler = logging.StreamHandler(stream)
    if fmt == "json":
        pre = shared_processors(service, clock)
        handler.setFormatter(structlog.stdlib.ProcessorFormatter(
            foreign_pre_chain=pre,
            processors=[
                structlog.stdlib.ProcessorFormatter.remove_processors_meta,
                structlog.processors.format_exc_info,  # traceback -> one "exception" string
                structlog.processors.JSONRenderer(sort_keys=True),
            ],
        ))
        structlog.configure(
            processors=[*pre, structlog.stdlib.ProcessorFormatter.wrap_for_formatter],
            logger_factory=structlog.stdlib.LoggerFactory(),
            wrapper_class=structlog.stdlib.BoundLogger,
            cache_logger_on_first_use=False,
        )
    elif fmt == "text":
        handler.setFormatter(logging.Formatter(TEXT_FORMAT))
        structlog.configure(
            processors=[text_message],
            logger_factory=structlog.stdlib.LoggerFactory(),
            wrapper_class=structlog.stdlib.BoundLogger,
            cache_logger_on_first_use=False,
        )
    else:
        raise ValueError(f"unknown log format {fmt!r}; use json or text")

    root = logging.getLogger()
    for old in list(root.handlers):
        root.removeHandler(old)
    root.addHandler(handler)
    root.setLevel(level.upper())
    # uvicorn installs its own handlers; drop them so its lines reach ours, once.
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        lg.handlers.clear()
        lg.setLevel(logging.NOTSET)  # another configuration may have raised it
        lg.propagate = True
    return handler
