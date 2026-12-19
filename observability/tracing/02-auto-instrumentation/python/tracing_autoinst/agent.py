"""How to run the Python auto-instrumentation agent, and how to check what it captured.

Author: Animesh Kumar Dubey

``opentelemetry-instrument`` reads its whole configuration from ``OTEL_*`` variables. Three of
them change what ends up in your tracing backend more than anything else:

* ``OTEL_SEMCONV_STABILITY_OPT_IN=http``: without it the Python HTTP instrumentations still emit
  the *old* attribute names (``http.method``, ``http.status_code``, ``http.url``), so a dashboard
  built on the stable names (what the Java agent emits) shows nothing for Python services.
* ``OTEL_PYTHON_ASGI_EXCLUDE_SPANS=receive,send``: the ASGI middleware adds an INTERNAL span for
  every ``http.response.start`` and body chunk; that is 4 of the 7 spans in this lesson's trace.
* ``OTEL_INSTRUMENTATION_HTTP_CAPTURE_HEADERS_*``: capturing request headers is how a bearer
  token ends up in Jaeger. List the headers you want and always set the ``SANITIZE_FIELDS``.

``instrument`` does the same thing in code, for tests and for apps that cannot change their
start command.
"""

from __future__ import annotations

from typing import Iterable

import httpx
from fastapi import FastAPI
from opentelemetry.sdk.trace import TracerProvider

NOISE_SUFFIXES = (" http send", " http receive")


def agent_env(traces_endpoint: str, service: str, tuned: bool = True) -> dict[str, str]:
    """Environment for ``opentelemetry-instrument``; ``tuned`` adds the three settings above."""
    env = {
        "OTEL_SERVICE_NAME": service,
        "OTEL_TRACES_EXPORTER": "otlp",
        "OTEL_METRICS_EXPORTER": "none",
        "OTEL_LOGS_EXPORTER": "none",
        "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf",
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": traces_endpoint,
        "OTEL_BSP_SCHEDULE_DELAY": "200",
        "OTEL_PYTHON_EXCLUDED_URLS": "healthz",
        "OTEL_INSTRUMENTATION_HTTP_CAPTURE_HEADERS_SERVER_REQUEST": "authorization,x-request-id",
    }
    if tuned:
        env |= {
            "OTEL_SEMCONV_STABILITY_OPT_IN": "http",
            "OTEL_PYTHON_ASGI_EXCLUDE_SPANS": "receive,send",
            "OTEL_INSTRUMENTATION_HTTP_CAPTURE_HEADERS_SANITIZE_FIELDS": "authorization,cookie,.*token.*",
        }
    return env


def instrument(app: FastAPI, client: httpx.AsyncClient, provider: TracerProvider, quiet: bool = True) -> None:
    """Programmatic auto-instrumentation of one app and its outbound client."""
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor

    FastAPIInstrumentor.instrument_app(app, tracer_provider=provider,
                                       exclude_spans=["receive", "send"] if quiet else None)
    HTTPXClientInstrumentor.instrument_client(client, tracer_provider=provider)


def noise(span_names: Iterable[str]) -> tuple[int, int]:
    """(noise spans, all spans): how many spans are ASGI send/receive bookkeeping."""
    names = list(span_names)
    return sum(n.endswith(NOISE_SUFFIXES) for n in names), len(names)


def leaks(spans: Iterable[dict], secrets: Iterable[str]) -> list[str]:
    """``span: attribute`` for every attribute value that contains one of ``secrets``."""
    found = []
    for s in spans:
        for key, value in sorted(s["attributes"].items()):
            text = " ".join(map(str, value)) if isinstance(value, (list, tuple)) else str(value)
            if any(secret in text for secret in secrets):
                found.append(f"{s['name']}: {key}")
    return found
