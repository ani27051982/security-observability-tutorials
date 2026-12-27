# Grafana, Loki, Tempo and Prometheus in Docker Compose: one Collector, three stores, linked datasources

Author: Animesh Kumar Dubey

> otel/opentelemetry-collector-contrib 0.167.0, grafana/tempo:3.1.2, grafana/loki:3.7.11, prom/prometheus:v3.17.0
> (OTLP receiver, exemplar storage), grafana/grafana:13.3.3, Docker Compose v2. A Python app emits traces, metrics
> and logs; the Java version runs the same static checks. `make test`, `make java`, `make up`.

Builds on [01-collector-pipelines](../01-collector-pipelines/). Next: [03-metric-to-trace-to-logs](../03-metric-to-trace-to-logs/)
uses this stack to go from a slow metric to its logs. Tempo on its own: [tracing/06-jaeger-and-tempo](../../tracing/06-jaeger-and-tempo/).
Pattern background: [log aggregation (Python)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/logaggregation),
[(Java)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/java/microservices/logaggregation).

![The checkout app sends traces, metrics and logs with one Resource over OTLP/HTTP to the Collector (memory_limiter, resource, batch), which exports each signal to Tempo 3.1.2, Loki 3.7.11 and Prometheus v3.17.0; Grafana 13.3.3 reads all three as datasources and has no anonymous access](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  A[checkout app<br/>traces, metrics, logs] -->|OTLP/HTTP :4318| C[otelcol]
  C -->|otlphttp| T[(Tempo)]
  C -->|otlphttp /otlp| L[(Loki)]
  C -->|otlphttp /api/v1/otlp| P[(Prometheus)]
  G[Grafana] --> T & L & P
  P -. exemplar trace_id .-> T
  T -. traces to logs .-> L
  L -. derived field trace_id .-> T
```

## The problem

The common way to get "metrics, logs and traces" is three agents, three SDKs and three label schemes:
a Prometheus client library scraped by Prometheus, a log shipper tailing files into Loki, a tracing SDK
exporting to Tempo. Nothing joins them except a timestamp. This stack has **one** OTLP endpoint and **one**
Resource per process, so `service.name` is a Tempo service, a Prometheus label
(`promote_resource_attributes`) and a Loki stream label, and every log record carries the trace id.

The stack has a second problem built in: none of Tempo, Loki or Prometheus authenticates readers or
writers in this configuration. A Compose file that publishes `"3100:3100"` binds to every interface,
and anyone on the network can read every log line and push fake metrics. Every port here is on
`127.0.0.1`, Grafana has anonymous access off, and a lint checks both before anything starts (a test
also reads the published ports of the running stack).

## When to use it and when not to

**Use it** for local development, demos, integration tests of instrumentation (as here), and small
single-host deployments where the data is not sensitive.

**Do not** run it as-is for production: single binaries with local disks, no authentication, no
retention or tenant limits tuned, no HA. The same components in production run as separate services
(or Grafana Cloud / Mimir), with object storage and an authenticating gateway.

## Requirements

**Functional**

* Every image has an exact release tag; every published port is on 127.0.0.1; every mounted file exists;
  Grafana: anonymous access off, the labelled demo admin password `dev-only-not-a-secret`.
* All five datasource links resolve (Prometheus exemplar -> Tempo, Tempo -> Loki, Tempo -> Prometheus twice, Loki derived field -> Tempo).
  The two Tempo -> Prometheus links name the right datasource but show nothing yet: the trace-to-metrics link needs
  `queries`, and the service map needs `traces_service_graph_*` series, which come from Tempo's metrics generator (not enabled here).
* Every Collector exporter targets a service in the Compose file.
* Component checks pass: `otelcol-contrib validate`, `promtool check config`, `loki -verify-config`.
* One request -> a trace in Tempo, a log record in Loki with that trace id (filterable with `| trace_id="..."`),
  a histogram in Prometheus whose bucket carries that trace id as an exemplar; the Collector adds
  `deployment.environment.name=compose` to all three.
* Grafana: 401 without credentials; with them, all three datasources report healthy, and a trace is readable through Grafana's datasource proxy.

**Non-functional**

* `docker compose up` to all five ready in about 20 seconds; the integration module about 35 seconds.
* Host ports come from environment variables, so tests use free ports and parallel runs do not collide.

## How it works

```yaml
# configs/otelcol.yaml: one receiver, one exporter per store
exporters:
  otlphttp/tempo:      {endpoint: http://tempo:4318}
  otlphttp/loki:       {endpoint: http://loki:3100/otlp}
  otlphttp/prometheus: {endpoint: http://prometheus:9090/api/v1/otlp}
```

```yaml
# compose.yaml
prometheus:
  command: [--config.file=/etc/prometheus/prometheus.yaml, --web.enable-otlp-receiver, --enable-feature=exemplar-storage]
  ports: ["127.0.0.1:${PROMETHEUS_PORT:-9090}:9090"]
```

The app sets up three providers with one Resource and bridges Python `logging` to the OpenTelemetry
logs SDK, so every `log.info(...)` inside a span carries its trace and span id:

```python
# python/collector_lgtm_stack/telemetry.py
class OtelLogHandler(logging.Handler):
    def emit(self, record):
        self.otel.emit(body=record.getMessage(), severity_text=record.levelname,
                       severity_number=SEVERITY.get(record.levelno, SeverityNumber.INFO), attributes=attrs)
```

The histogram is recorded inside the span, which is what makes the SDK attach an exemplar:

```python
_state["duration"].record(seconds, {"http.route": "/checkout"})   # inside start_as_current_span(...)
```

`stack.py` / `StackLint.java` are the static checks; `datasources.yaml` provisions Grafana with the links.

## Run it

```bash
make up                  # Grafana http://127.0.0.1:3000 (admin / dev-only-not-a-secret)
make run                 # the checkout app on :8000
curl -XPOST 'localhost:8000/checkout?delay_ms=700'
make down
make unit regression integration java
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_lgtm_stack_unit.py` | unit | the stack passes its lint; five classic mistakes are each caught; the datasource link graph; Collector targets; `validate`, `promtool` and `loki -verify-config` on the real images; one request's span, exemplar and log share a trace id |
| `tests/regression/test_lgtm_stack_regression.py` | regression | images, published ports, pipelines and datasource links vs golden |
| `tests/integration/test_lgtm_stack_integration.py` | integration | `docker compose up`; the trace in Tempo, the WARNING with its trace id in Loki, the histogram in Prometheus, Grafana 401 anonymous and healthy datasources, the trace through Grafana's proxy, only loopback ports published |
| `java/.../StackLintTest.java` | Java | the same static checks in Java |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| Ports published on all interfaces | anyone on the network reads logs and traces, pushes metrics | `127.0.0.1:` in Compose; a lint |
| `:latest` images | a different stack next week; config keys removed between majors | exact tags, upgraded on purpose |
| Loki without `allow_structured_metadata` (or schema older than v13) | OTLP logs rejected | `schema: v13`, `tsdb`, structured metadata on |
| Prometheus without `--web.enable-otlp-receiver` | the Collector's metrics export gets 404 | the flag, plus `exemplar-storage` for exemplars |
| A datasource link to a uid that does not exist | the "logs for this span" button does nothing | lint the links |
| High-cardinality resource attributes promoted to labels | more series on every restart (`process.pid`, `container.id`); `service.instance.id` already arrives as the `instance` label, one per process | promote only stable keys |

## Real-world notes

* Grafana's own "LGTM" Docker image packs the same components into one container for demos; separate
  services, as here, show where each signal goes and let each be configured and checked.
* In production, Prometheus usually scrapes or receives remote-write; OTLP push into Prometheus is newer
  and convenient for short-lived jobs and for keeping one protocol from app to store.
* Loki's OTLP ingest stores most attributes as **structured metadata**, not labels: cheap to store,
  filterable per query, and it keeps the label index small.
