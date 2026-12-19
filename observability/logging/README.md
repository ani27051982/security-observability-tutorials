# Logging: structured, correlated, affordable, safe, and queryable

Author: Animesh Kumar Dubey

Five lessons, each in Python (FastAPI, structlog) and Java (Spring Boot 4.2.1), each proven by unit, regression and
integration tests. Start at 01; every lesson builds on the one before it.

| Lesson | What it proves |
|---|---|
| [01-structured-json-logs](01-structured-json-logs/) | One JSON event per line from every logger in the process: three requests ship as 6 events instead of 73, and a customer name can no longer forge an admin-login line. The real uvicorn process and the Spring Boot jar write nothing but JSON. |
| [02-trace-ids-in-every-line](02-trace-ids-in-every-line/) | `trace_id`/`span_id` read from the current span at write time; continued across services via `traceparent`; a naive thread pool drops 20 of 120 lines into orphan traces; the id in a log line opens the trace in Jaeger 2.23. |
| [03-levels-and-sampling](03-levels-and-sampling/) | Temporary DEBUG with a TTL behind an admin token; rate limits on noisy events; whole-request sampling cuts 70.27 GB/day to 4.69 GB/day with all 100 failures complete, while per-line sampling leaves 5 of 4,711 requests whole. Python and Java make the same decision per trace id. |
| [04-pii-redaction](04-pii-redaction/) | Seven generated secrets pushed through eight leak paths (request models, headers, uvicorn's access log, tracebacks, `repr`, SDK arguments): all leak without redaction, none with it, in the real process and the real jar. |
| [05-shipping-and-querying-with-loki](05-shipping-and-querying-with-loki/) | JSON files shipped by the OpenTelemetry Collector 0.167 to Loki 3.7 over OTLP; one label, the rest structured metadata; LogQL counts by level and finds lines by `order_id` and `trace_id`; a LogQL injection lets one customer read another's lines until values are escaped. |

```bash
make -C ../.. test SECTION=observability/logging        # every Python test (integration needs Docker)
make -C ../.. coverage SECTION=observability/logging    # unit + regression with the 90% gate
make -C ../.. java SECTION=observability/logging        # every Java module, 90% line coverage each
```

CI: [.github/workflows/logging.yml](../../.github/workflows/logging.yml).
