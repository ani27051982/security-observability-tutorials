# Micrometer and OpenTelemetry metrics: pull, push, and the names Prometheus gives them

Author: Animesh Kumar Dubey

> Python 3.13 with the **OpenTelemetry metrics SDK 1.46** (OTLP/HTTP exporter); Java 21 with Spring Boot 4.2.1,
> **Micrometer 1.18** (Prometheus and OTLP registries at once); **Prometheus v3.17.0** with its native OTLP receiver.
> `make test` (integration needs Docker), `make java`.

Builds on [01-red-use-and-golden-signals](../01-red-use-and-golden-signals/) (the same instruments, pulled). Next:
[03-histograms-percentiles-and-exemplars](../03-histograms-percentiles-and-exemplars/) pushes exponential histograms the
same way. The log side of OTLP is in [logging/05](../../logging/05-shipping-and-querying-with-loki/).

![The OpenTelemetry API in Python pushes OTLP with dotted names and cumulative temporality; Micrometer in Java is scraped as Prometheus text; Prometheus 3.17's OTLP receiver translates names, sets job from service.name and keeps resources in target_info](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  O[OpenTelemetry API<br/>orders.placed unit order] -->|OTLP push, cumulative| R[Prometheus 3.17<br/>/api/v1/otlp/v1/metrics]
  D[same app, delta temporality] -->|OTLP push| R
  M[Micrometer MeterRegistry] -->|OTLP push| R
  M -->|/actuator/prometheus| S[Prometheus text]
  R --> N[orders_placed_total<br/>job = service.name]
  R -. dropped .-> X[delta counters and histograms]
```

## The problem

There are two instrumentation APIs in wide use (Micrometer in the JVM world, OpenTelemetry everywhere) and two ways to
move the numbers (Prometheus scraping text, or OTLP pushing protobuf). Each combination works; the surprises are at
the seams:

* **Names change on the way.** OpenTelemetry names are dotted and carry a separate unit; Prometheus names are
  underscored and carry the unit as a suffix. Prometheus 3 translates on ingestion, and the integration test checks
  eleven instruments against [naming.py](python/metrics_otel/naming.py):

  | OpenTelemetry instrument | Prometheus series |
  |---|---|
  | `http.server.request.duration` histogram, `s` | `http_server_request_duration_seconds_bucket/_sum/_count` |
  | `orders.placed` counter, `{order}` | `orders_placed_total` |
  | `orders.in_flight` up-down counter, `{order}` | `orders_in_flight` |
  | `network.io` counter, `By` | `network_io_bytes_total` |
  | `queue.utilization` gauge, `1` | `queue_utilization_ratio` |
  | `messaging.process.rate` gauge, `{message}/s` | `messaging_process_rate_per_second` |

* **Two conventions in one company.** Micrometer names the same queue gauge `queue_utilization` (no `_ratio`) and the
  HTTP histogram `http_server_requests_seconds`; OpenTelemetry semantic conventions say
  `http_server_request_duration_seconds`. Dashboards written for one return nothing for the other.
* **Delta temporality is silently dropped.** The OTel SDK can export counters and histograms as deltas (increments
  since the last export, the default for some vendors). Prometheus stores cumulative series; by
  default it logs `invalid temporality and type combination` and keeps nothing. (Its feature flag
  `otlp-native-delta-ingestion` is experimental and stores the raw increments; `otlp-deltatocumulative` is deprecated.) The test runs
  the same app twice, cumulative and delta: only the cumulative one's `orders_placed_total` exists.

## When to use it and when not to

**Pull (scrape)** when Prometheus can reach every instance (Kubernetes service discovery): `up` tells you a target is
down, and the target does no work when nobody scrapes. **Push (OTLP)** for short-lived jobs, serverless, networks
Prometheus cannot reach, or when the Collector fans out to several backends.

**Micrometer** in Spring applications: it is what the framework instruments with. **The OpenTelemetry API** for
everything else and for cross-language consistency; in Java the two meet through the OTLP registry (this lesson) or the
OpenTelemetry Micrometer bridge.

## Requirements

**Functional (unit tests)**

- Five instrument kinds with units and semantic-convention attributes; histogram boundaries from the semconv advice
  (`0.005 ... 10` s).
- A crash is recorded as a 500 with its `error.type`; a client that hangs up leaves no order in flight.
- Cumulative export reports running totals (2, then 3); delta reports increments (2, then 1).
- `prometheus_name()` implements the translation, including no double unit (`jvm.memory.bytes.used` + `By`) and `/` units.
- Java: Prometheus text uses Micrometer's names (`orders_placed_total`, `network_io_bytes_total`,
  `queue_utilization`); the OTLP registry pushes protobuf carrying the dotted `orders.placed` and `service.name`.

**Non-functional (integration test)**

- Every pushed instrument is stored under the predicted name; `job` is the service name.
- The delta-temporality service leaves no counter and no histogram behind.
- The Spring Boot jar pushes OTLP to the same Prometheus and serves Prometheus text; both show `orders_placed_total` 4.

## How it works

**Python: instruments and a provider** ([telemetry.py](python/metrics_otel/telemetry.py)):

```python
placed = meter.create_counter("orders.placed", unit="{order}", description="Orders placed")
duration = meter.create_histogram("http.server.request.duration", unit="s",
                                  explicit_bucket_boundaries_advisory=[0.005, 0.01, ..., 10])
...
temporality = {Counter: AggregationTemporality.DELTA, Histogram: AggregationTemporality.DELTA} if delta else None
PeriodicExportingMetricReader(OTLPMetricExporter(endpoint=endpoint, preferred_temporality=temporality), ...)
```

The endpoint is Prometheus itself (`/api/v1/otlp/v1/metrics`, enabled with `--web.enable-otlp-receiver`); in production
it is usually the Collector, which can also convert deltas (`deltatocumulative` processor).

**Failures are measurements too** ([app.py](python/metrics_otel/app.py)). A handler that raises never returns a
response to the middleware, so the duration is recorded in a `finally`: a crash gets `http.response.status_code` 500
and `error.type` with the exception's class, as the semantic conventions ask. A client that hangs up while sending its
body gets only `error.type="ClientDisconnect"`, because no status was sent and it is not the service's error. The
decrement of `orders.in_flight` is in a `finally` for the same reason: an up-down counter that misses one decrement
stays one too high until the process restarts.

**Java: one registry, two exports.** With `micrometer-registry-prometheus` and `micrometer-registry-otlp` on the
classpath, Spring Boot creates both and a composite in front of them. One trap, found while building this lesson: in
Spring Boot 4 the OTLP registry is only auto-configured when the `spring-boot-opentelemetry` module is present
([pom.xml](java/pom.xml)); without it the condition report says `OtlpMetricsExportAutoConfiguration: did not match`
and nothing is pushed, with no warning.

```properties
management.otlp.metrics.export.enabled=false          # on with a URL in the integration test
management.otlp.metrics.export.step=1s
management.otlp.metrics.export.aggregation-temporality=cumulative
```

## Run it

```bash
docker run --rm --network host prom/prometheus:v3.17.0 --config.file=/etc/prometheus/prometheus.yml --web.enable-otlp-receiver &
OTLP_METRICS_ENDPOINT=http://127.0.0.1:9090/api/v1/otlp/v1/metrics make run-python
curl -XPOST 'localhost:8000/checkout?items=3'
curl -s localhost:9090/api/v1/query --data-urlencode 'query=orders_placed_total'
make test && make java
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| [test_otel_metrics_unit.py](tests/unit/test_otel_metrics_unit.py) | unit | instruments, units, attributes and boundaries; cumulative vs delta values; the naming rules; crashes and client disconnects |
| [test_otel_metrics_regression.py](tests/regression/test_otel_metrics_regression.py) | regression | the naming table for 11 instruments ([prometheus_names.json](tests/regression/golden/prometheus_names.json)) |
| [test_otel_metrics_integration.py](tests/integration/test_otel_metrics_integration.py) | integration | Prometheus stores every pushed instrument under the predicted name; delta is dropped; the jar pushes and serves the same counter |
| [OtelMetricsTest.java](java/src/test/java/dev/animesh/secobs/metrics/otel/OtelMetricsTest.java) | Java | Micrometer's Prometheus names; the OTLP registry's protobuf to a local HTTP server carries dotted names and the service name |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| Delta temporality into Prometheus | `checkout-delta` has no counter or histogram | cumulative for Prometheus, or the Collector's `deltatocumulative` |
| Failures that raise are not recorded | without the `finally` the crash test finds no duration, and one hang-up leaves `orders.in_flight` at 1 | record and decrement in a `finally` |
| Dashboards for one naming convention | Micrometer `queue_utilization` vs OTLP `queue_utilization_ratio` | pick one convention per organisation; Micrometer can follow OTel semconv via the OTLP path |
| OTLP registry silently absent (Spring Boot 4) | condition report: missing `OpenTelemetryProperties` | add `spring-boot-opentelemetry` (or the starter) |
| Unit annotations in names | `{order}` is dropped, never appended | units for physics (`s`, `By`), annotations for counted things |
| Resource attributes lost | they land in `target_info`, joined on `job` and `instance` | promote the few you query to labels in Prometheus' `otlp.promote_resource_attributes` |

## Real-world notes

- **The Collector in the middle** is the common production shape: apps push OTLP to a local Collector, which batches,
  converts temporality, drops or renames, and exports to Prometheus (remote write or OTLP) and elsewhere.
- **Prometheus 3 can keep dots** (`otlp.translation_strategy: NoUTF8EscapingWithSuffixes` with UTF-8 names), so
  `orders.placed_total` could be queried as `{"orders.placed_total"}`. Most teams keep the underscore translation until
  every tool in their chain understands UTF-8 names.
- **Push needs a liveness signal.** A pushed series that stops is indistinguishable from a quiet service; alert on
  `absent_over_time` or on `target_info` going stale, where a scrape would have given you `up == 0`.
