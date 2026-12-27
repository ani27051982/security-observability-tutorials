# RED, USE and the four golden signals: one metric contract, two languages

Author: Animesh Kumar Dubey

> Python 3.13 with **prometheus_client 0.27**; Java 21 with **Spring Boot 4.2.1 actuator and Micrometer 1.18**
> (Prometheus registry); **Prometheus v3.17.0** in the integration test. `make test` from this folder (integration
> needs Docker), `make java`.

First lesson of [metrics](../). Next: [02-micrometer-and-otel-metrics](../02-micrometer-and-otel-metrics/) (the same
instruments pushed over OTLP), [03-histograms-percentiles-and-exemplars](../03-histograms-percentiles-and-exemplars/)
(why the p99 here is computed the way it is). Related in engineering-tutorials:
[latency percentiles and capacity planning](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/scalability/latency-percentiles-capacity-planning),
the [health check](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/healthcheck)
and [bulkhead](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/java/microservices/bulkhead) patterns
(a bounded pool is a bulkhead; its USE metrics are how you see it fill).

![orders-python and orders-java expose the same metric names; RED is http_server_requests_seconds with method, uri, status and outcome; USE is the pool's active, max, pending and timeouts; Prometheus answers the golden-signal queries by job](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)). The latency numbers
come from [tests/regression/golden/outage_latency.json](tests/regression/golden/outage_latency.json).*

```mermaid
flowchart LR
  P[orders-python<br/>/metrics] -->|scrape 1s| PR[(Prometheus 3.17)]
  J[orders-java<br/>/actuator/prometheus] -->|scrape 1s| PR
  PR --> T[traffic: rate of _count by job]
  PR --> E[errors: SERVER_ERROR share by job]
  PR --> L[latency: p99 of SUCCESS by job]
  PR --> S[saturation: pool pending, active/max]
```

## The problem

Three methods, one idea: measure what users feel (RED for request-driven services: **R**ate, **E**rrors, **D**uration),
what resources feel (USE: **U**tilization, **S**aturation, **E**rrors), and summarise it as Google SRE's four golden
signals (latency, traffic, errors, saturation). Teams get them wrong in three repeatable ways:

* **Latency averaged over errors.** Failures are usually fast. The regression test sends 100 requests per row,
  successful ones take 200 ms, failures 5 ms:

  | error share | mean latency, all requests | mean latency, successful requests |
  |---|---|---|
  | 0% | 200.0 ms | 200.0 ms |
  | 10% | 180.5 ms | 200.0 ms |
  | 50% | **102.5 ms** | 200.0 ms |
  | 90% | **24.5 ms** | 200.0 ms |

  During an outage with 90% errors the dashboard says latency improved eightfold. Measure latency on `outcome="SUCCESS"`.
* **Different names per language.** A Python service exporting `request_latency_ms` next to Java's
  `http_server_requests_seconds` needs two dashboards and two alerts. Here the Python app uses Micrometer's names and
  labels (`method`, `uri`, `status`, `outcome`) and the same buckets, and the Java test reads the Python app's golden
  contract and checks every family, type and label exists in the Java scrape.
* **Saturation is missing.** Latency and errors move after the pool is full. `db_pool_connections_pending > 0` is the
  early warning; `timeout_total` is the moment users start getting 503s.

## When to use it and when not to

**RED** for anything that serves requests (HTTP, gRPC, a queue consumer: rate of messages, failed messages, processing
time). **USE** for anything with a capacity: connection and thread pools, queues, CPU, disks. The **golden signals**
are what the first dashboard and the first alerts of a service should show.

**Not enough alone** for batch jobs (use last-success timestamps and durations), or for business health (an orders
service can be green on RED while nobody can check out because the price API returns zero: add a business counter).

## Requirements

**Functional (unit tests)**

- One histogram, `http_server_requests_seconds`, labelled by method, **route template** (`/orders/{order_id}`, never
  `/orders/o-17`), status and outcome; unmatched paths share `uri="UNKNOWN"`; `/metrics` is not counted.
- The pool exposes `db_pool_connections_active`, `_max`, `_pending` and `_timeout_total`, which move under contention:
  2 of 2 active and 1 pending while 3 threads compete, then one timeout.
- A request whose handler crashes, or that is cancelled at shutdown, is counted once as a 500 with its duration, and
  gives its pool connection back.
- An exhausted pool answers 503, counted as `SERVER_ERROR` and as a pool timeout.

**Non-functional (regression, Java and integration tests)**

- The metric contract (names, types, labels) is a golden file; the Java app satisfies the same file.
- Prometheus scrapes both real apps every second; the six queries in [signals.py](python/metrics_red/signals.py)
  answer for both jobs; the error ratio is 0.1 to 0.3 for the 1-in-5 failures sent; the p99 of successful 20 ms
  requests is at most 250 ms (25 to 50 ms on an idle machine).

## How it works

**Python: Micrometer's names by hand** ([app.py](python/metrics_red/app.py)):

```python
requests = Histogram("http_server_requests_seconds", "HTTP server requests",
                     ["method", "uri", "status", "outcome"], buckets=BUCKETS, registry=registry)
...
start, status = clock.now(), 500        # a crash or a cancelled request has no response: the server answers 500
try:
    response = await call_next(request)
    status = response.status_code
    return response
finally:
    route = request.scope.get("route")
    uri = route.path if route is not None else "UNKNOWN"   # the template, never the raw path
    requests.labels(request.method, uri, str(status), outcome(status)).observe(clock.now() - start)
```

The `finally` matters more than it looks. When a handler raises, `call_next` raises too, and a line after it never
runs: the client gets a 500 from the server's outer error handler, and the counter has nothing. The error rate then
shows only the failures somebody expected and turned into a response, and a deploy that crashes every checkout looks
like a drop in traffic. `POST /orders/{order_id}/pay?crash=true` does it in both apps, and the integration test counts
those requests in Prometheus. Micrometer's filter already does the same: it sets the status to 500, keeps
`outcome="SERVER_ERROR"` and adds the exception's class as a label. A client that hangs up does not stop the handler
in uvicorn, so that request is counted with the status it would have received.

`disable_created_metrics()` switches off prometheus_client's `*_created` series: they double the series count and
Micrometer has none, so the two apps would differ.

**Java: Spring Boot does RED; we add USE** ([ConnectionPool.java](java/src/main/java/dev/animesh/secobs/metrics/red/ConnectionPool.java)):

```java
Gauge.builder("db.pool.connections.active", active, AtomicInteger::get).register(registry);
Gauge.builder("db.pool.connections.pending", pending, AtomicInteger::get).register(registry);
Gauge.builder("db.pool.connections.max", () -> size).register(registry);
this.timeouts = Counter.builder("db.pool.connections.timeout").register(registry);
```

```properties
management.metrics.distribution.slo.http.server.requests=5ms,25ms,50ms,100ms,250ms,500ms,1s
```

Micrometer's Prometheus naming turns dots into underscores, adds `_seconds` to timers and `_total` to counters, which
is how both apps end up identical. In a real service HikariCP registers `hikaricp_connections_active` and friends
for you; the hand-written pool shows what those numbers mean.

**One set of queries** ([signals.py](python/metrics_red/signals.py)):

```python
"errors": 'sum by (job) (rate(http_server_requests_seconds_count{outcome="SERVER_ERROR"}[1m]))'
          " / sum by (job) (rate(http_server_requests_seconds_count[1m]))",
"latency_p99": 'histogram_quantile(0.99, sum by (job, le) '
               '(rate(http_server_requests_seconds_bucket{outcome="SUCCESS"}[1m])))',
```

## Run it

```bash
make run-python                # :8000, /metrics
make run-java                  # :8080, /actuator/prometheus
curl -s localhost:8000/orders/o-1; curl -s -XPOST 'localhost:8000/orders/o-1/pay?fail=true'
curl -s -XPOST 'localhost:8000/orders/o-1/pay?crash=true'      # a traceback in the app, one more 500 in the metric
curl -s localhost:8000/metrics | grep http_server_requests_seconds_count
make test && make java
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| [test_red_unit.py](tests/unit/test_red_unit.py) | unit | route-template labels and outcomes; the mean-latency illusion (200 ms to 151.2 ms with a quarter of requests failing fast); pool gauges under contention; 503 on exhaustion; a crash and a cancelled request counted as a 500 |
| [test_red_regression.py](tests/regression/test_red_regression.py) | regression | the metric contract ([metric_contract.json](tests/regression/golden/metric_contract.json)), the six queries, the outage table |
| [test_red_integration.py](tests/integration/test_red_integration.py) | integration | Prometheus 3.17 scrapes the uvicorn app and the jar; the same queries answer by job; error ratio and p99 as sent; every failure sent is counted, half of them crashes |
| [RedTest.java](java/src/test/java/dev/animesh/secobs/metrics/red/RedTest.java) | Java | the Java scrape satisfies the Python contract; 503 and a timeout on an exhausted pool; USE gauges under contention; a crash is counted as a 500 and frees its connection |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| Mean latency over all outcomes | 200 ms becomes 24.5 ms at 90% errors | quantiles on `outcome="SUCCESS"`; alert on errors separately |
| Crashes missing from the error rate | an exception skips the code after `call_next`; without the `finally` the crash tests find no series | record in a `finally`, with 500 as the status when there is no response |
| Raw paths as labels | `uri="UNKNOWN"` for 404s; templates for the rest | label by route template (lesson [04](../04-cardinality-traps/) measures the explosion) |
| Names differ per language | the Java test fails if any family of the Python contract is missing | one naming convention (Micrometer's or OTel semantic conventions) for every service |
| Saturation not measured | `pending` and `timeout_total` move before latency does | instrument every bounded resource |
| 4xx counted as errors | `CLIENT_ERROR` is a separate outcome | the error SLI counts `SERVER_ERROR` (a client's bad request is not your outage) |

## Real-world notes

- **Golden signals are per user journey, not per pod.** Aggregate by service (`job`) and route; look at instances only
  to find the bad one.
- **Choose buckets around the SLO.** The buckets here bracket a 250 ms target so "share under 250 ms" is exact. Lesson
  [03](../03-histograms-percentiles-and-exemplars/) shows native histograms, which remove the choice.
- **Errors are a ratio, alerts are a burn rate.** Lesson [05](../05-promql-and-recording-rules/) turns these queries into
  recording rules and multi-window burn-rate alerts; lesson [06](../06-dashboards-as-code/) into a dashboard.
- **Do not alert on saturation alone.** A pool at 100% with no waiting is efficient; alert on pending plus latency or
  timeouts.
