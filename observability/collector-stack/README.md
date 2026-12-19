# Collector stack: OpenTelemetry Collector pipelines, the Grafana/Loki/Tempo/Prometheus stack, and joining the signals

Author: Animesh Kumar Dubey

Three lessons, each with a Python and a Java version. `make test` inside a lesson runs its Python tests; `make java` its
Java tests. CI: [`.github/workflows/collector-stack.yml`](../../.github/workflows/collector-stack.yml).

| Lesson | What it proves |
|---|---|
| [01-collector-pipelines](01-collector-pipelines/) | `otelcol-contrib validate` (pinned image) rejects unknown types and undefined references but accepts a config with six real problems; a lint finds them; a gateway Collector drops health checks, deletes auth headers and hashes e-mails before data reaches a stand-in vendor |
| [02-grafana-loki-tempo-prometheus-compose](02-grafana-loki-tempo-prometheus-compose/) | one Collector feeds Tempo, Loki and Prometheus in Docker Compose; every component's config check passes; one request appears in all three with one trace id; Grafana's datasources are healthy and linked; only loopback ports and no anonymous access |
| [03-metric-to-trace-to-logs](03-metric-to-trace-to-logs/) | one slow checkout in twenty is found from its histogram exemplar, its Tempo trace names the slow span, and Loki returns the one warning from that span; customer ids stay out of metric labels |

Shared test helpers (start the Compose stack on free ports, retry loops) are in [_lib/](_lib/) and are not lesson code.
