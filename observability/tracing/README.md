# Tracing: OpenTelemetry from the span model to the backend, with the security problems on the way

Author: Animesh Kumar Dubey

Six lessons, each with a Python (FastAPI) and a Java (Spring Boot 4.2.1) version; lesson 03 adds Go 1.27.
`make test` inside a lesson runs its Python tests; `make java` its Java tests. CI: [`.github/workflows/tracing.yml`](../../.github/workflows/tracing.yml).
Extra Python packages for this section (auto-instrumentation, Kafka) are pinned in [requirements.txt](requirements.txt).

| Lesson | What it proves |
|---|---|
| [01-otel-concepts](01-otel-concepts/) | one checkout is one trace with one SERVER root; the Resource is sent once per batch (298 bytes) while a span costs 141 bytes; stable semantic-convention names; client spans error on 4xx, server spans only on 5xx |
| [02-auto-instrumentation](02-auto-instrumentation/) | the Python agent and the pinned Java agent 2.34.0 trace an app with no tracing code; defaults add 4 noise spans of 7, old attribute names and captured bearer tokens; a `?token=` leaks even when tuned and the Collector removes it |
| [03-manual-spans-and-attributes](03-manual-spans-and-attributes/) | attributes, events, one exception event, business outcomes that are not errors, links from a batch to its inputs; span limits (256 chars, 32 attributes); card numbers and e-mails removed by an SDK exporter and again by the Collector; Python, Java and Go |
| [04-context-propagation-http-and-kafka](04-context-propagation-http-and-kafka/) | traceparent and baggage across HTTP and a real Kafka 4.4.0 broker as one five-span trace; a client that sends baggage chooses the tenant and the trace id unless the edge starts a new root and drops its baggage |
| [05-head-vs-tail-sampling](05-head-vs-tail-sampling/) | 10% head sampling keeps 4% of errors; tail sampling in the real Collector keeps 100% of errors and slow traces with fewer spans; a client can force 100% sampling, and only a new root stops it |
| [06-jaeger-and-tempo](06-jaeger-and-tempo/) | one trace exported to Jaeger 2.23.0 and Tempo reads back as the same tree through both APIs (hex vs base64 ids); TraceQL and tag search; Tempo tenants separate but do not authenticate, Jaeger has no access control |

Shared test helpers (OTLP readers, a local OTLP receiver, the Collector in Docker) are in [_lib/](_lib/) and are not lesson code.
