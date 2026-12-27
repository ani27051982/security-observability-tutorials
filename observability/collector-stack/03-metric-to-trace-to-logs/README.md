# From a slow metric to its trace to its logs: exemplars and trace ids as join keys, asserted end to end

Author: Animesh Kumar Dubey

> The lesson-02 stack (Collector 0.167.0, Prometheus v3.17.0 with exemplar storage, Tempo 3.1.2, Loki 3.7.11),
> OpenTelemetry SDKs for all three signals (Python 1.46.2, Java 1.68.0). `make test`, `make java`.

Builds on [02-grafana-loki-tempo-prometheus-compose](../02-grafana-loki-tempo-prometheus-compose/) (the stack) and
[tracing/03-manual-spans-and-attributes](../../tracing/03-manual-spans-and-attributes/) (spans and events). Pattern background:
[correlation id (Python)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/correlationid),
[log aggregation (Python)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/logaggregation),
[distributed tracing (Go)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/go/microservices/distributedtracing).

![Step 1: the checkout_duration_seconds bucket le=1 has an exemplar with trace_id and span_id; step 2: Tempo returns that trace, whose slowest child is payments.charge at 800 ms; step 3: Loki filtered by that trace id returns the WARN line from that span: retrying would double-charge](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
sequenceDiagram
  participant P as Prometheus
  participant T as Tempo
  participant L as Loki
  Note over P: p99 of checkout_duration_seconds jumped
  P->>P: query_exemplars on the bucket series
  P-->>T: exemplar trace_id (value > 0.8 s, le="1")
  T->>T: GET /api/v2/traces/{id}: slowest child payments.charge, 800 ms
  T-->>L: trace_id, span_id
  L->>L: {service_name="checkout-correlation"} | trace_id="..."
  Note over L: WARN payments answered in 800 ms (retrying would double-charge)
```

## The problem

A latency panel shows the p99 of checkout jumped. Which request? Metrics are aggregates on purpose: a
histogram bucket counts requests, it does not remember them. Without a join key the investigation is a
guess with timestamps: find traces "around 14:02" with a duration "around 800 ms", then grep logs "around"
that time for "payments". With 20 requests a second it takes minutes; with 2,000 it does not work.

Two join keys fix it:

* an **exemplar**: when the histogram is recorded inside a span, the SDK stores that span's trace id and
  span id next to the bucket (a few per bucket, not one per request). Prometheus keeps them in
  exemplar storage and returns them from `/api/v1/query_exemplars`;
* the **trace id on every log record**, which the logs SDK takes from the current context.

The integration test sends 20 checkouts, one of them with an 800 ms payment, and asserts that the
investigation, run against the real stack with no timestamps and no guessing, finds that request's
trace, names `payments.charge` as the slow span, and returns exactly the one WARN line from that span
(out of the trace's 3 lines).

The privacy half of the problem: the customer id is useful in an investigation, so it is tempting to make
it a metric label. That creates one time series per customer (cardinality) and a customer list in the
metrics store. Here it is a span and log attribute, and the test checks the Prometheus series has no
customer label while Loki can still filter on it.

## When to use it and when not to

**Use exemplars** on latency histograms of request-serving code, where "show me one slow request" is the
first question; they cost a few samples per bucket per scrape.

**Do not** use them as a sampling mechanism or an audit log: Prometheus keeps a fixed-size exemplar ring
(`max_exemplars`), old ones disappear, and an exemplar points only at traces your sampling kept (tail
sampling in the tracing section keeps slow ones, which is the combination you want).

## Requirements

**Functional**

* The histogram data point has one attribute (`http.route`); its exemplars include the slow request's trace id, value and span id.
* Every log record of a request carries its trace id; the WARN carries the `payments.charge` span id.
* `slow_exemplars` keeps exemplars above the threshold, one per trace, slowest first; `slowest_child`
  picks the longest non-root span; `log_lines` orders Loki lines and keeps severity and span id.
* End to end on the lesson-02 stack: the slowest exemplar over 0.5 s is the 800 ms request, in bucket `le="1"`;
  its slowest child is `payments.charge` (> 790 ms); its logs are 3 lines, 1 of them in the slow span.
* No customer label on the metric; the customer id filterable in Loki.

**Non-functional**

* The investigation uses only the three HTTP APIs (no Grafana), so it can run in a runbook script or a CI check.

## How it works

```python
# python/collector_correlation/app.py
with tracer.start_as_current_span("payments.charge", kind=SpanKind.CLIENT, ...):
    time.sleep(payments_delay_ms / 1000)
    if took > 500:
        _log(SeverityNumber.WARN, f"payments answered in {took:.0f} ms (retrying would double-charge)", ...)
...
_state["duration"].record(seconds, {"http.route": "/checkout"})   # still inside the root span
```

```python
# python/collector_correlation/correlate.py
ex = prometheus.get("/api/v1/query_exemplars", params={"query": f'checkout_duration_seconds_bucket{{service_name="{service}"}}', ...})
for worst in slow_exemplars(ex, threshold_s):
    trace = tempo.get(f"/api/v2/traces/{worst.trace_id}").raise_for_status().json()
    if spans(trace):  # a trace that was sampled out is a 200 with nothing in it: try the next exemplar
        break
...
culprit = slowest_child(trace)
logs = log_lines(loki.get("/loki/api/v1/query_range", params={"query": logql(service, worst.trace_id), ...}).json())
```

`| trace_id="..."` filters on Loki **structured metadata**: the OTLP endpoint stores `trace_id` and
`span_id` there, not as labels, so it costs no index entries.

Java does the same with the SDK's three providers; the test reads the exemplar's span context from the
histogram point and the span context of each `LogRecordData`:

```java
duration.record(seconds, ROUTE);   // inside the span: the exemplar gets this trace id
log.logRecordBuilder().setSeverity(severity).setBody(body).setAllAttributes(attributes).emit();
```

## Run it

```bash
make up                         # the lesson-02 stack
make run                        # the app on :8000
curl -XPOST 'localhost:8000/checkout?payments_delay_ms=800'
# Grafana: Explore -> Prometheus -> checkout_duration_seconds_bucket, exemplars on -> click a dot -> Tempo -> "Logs for this span"
make down
make unit regression integration java
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_correlation_unit.py` | unit | the exemplar is the slow request's root span; every log line carries trace and span id; each of the three steps on recorded Prometheus, Tempo and Loki responses; the whole investigation on a MockTransport |
| `tests/regression/test_correlation_regression.py` | regression | the investigation report (bucket, spans, slowest child, logs and the WARN's Loki labels) vs golden |
| `tests/integration/test_correlation_integration.py` | integration | on the real stack: 1 slow request in 20 found from the metric, its trace and its one WARN line; no customer label in Prometheus; customer filterable in Loki |
| `java/.../CorrelationTest.java` | Java | exemplar and log context in the Java SDK; the three steps on the same recordings |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| Histogram recorded after the span ends | no exemplar, or one from an unrelated span | record inside the span |
| `OTEL_METRICS_EXEMPLAR_FILTER=always_off` or exemplar storage off in Prometheus | `query_exemplars` empty | `trace_based` filter, `--enable-feature=exemplar-storage` |
| The exemplar's trace was sampled out | Tempo answers 200 with an empty trace; `investigate` takes the next exemplar | tail-sample errors and slow traces (tracing/05) |
| Logs written outside the span (after it ends, another thread) | log lines without trace ids | log inside the span; propagate context to worker threads |
| Customer or user id as a metric label | series explosion, personal data in metrics | span and log attributes; exemplars for the pointer |
| Searching logs by trace id as a label | Loki index explosion | structured metadata (OTLP ingest does this) |

## Real-world notes

* This is the workflow Grafana's datasource links automate (exemplar -> trace -> logs); having it as code
  makes it testable and lets an alert annotate itself with "an example slow trace".
* Exemplars are sparse by design: a handful per bucket per export. That is enough to find *a* slow
  request, which is what an investigation needs first.
* The same join works with any backend that stores trace ids with logs and exemplars with metrics; the
  key is one SDK and one Resource per process, so the ids are the same everywhere.
