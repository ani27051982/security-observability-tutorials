# Metrics: signals, APIs, histograms, cardinality, rules and dashboards

Author: Animesh Kumar Dubey

Six lessons, each in Python (FastAPI, prometheus_client or the OpenTelemetry SDK) and Java (Spring Boot 4.2.1,
Micrometer), each proven by unit, regression and integration tests against Prometheus v3.17.0 (and Grafana 13.3.3 in
lesson 06). Start at 01.

| Lesson | What it proves |
|---|---|
| [01-red-use-and-golden-signals](01-red-use-and-golden-signals/) | RED for requests and USE for a connection pool under Micrometer's names in both languages; one set of six PromQL queries answers for the real Python app and the real jar; at 50% fast errors the mean latency "improves" from 200 ms to 102.5 ms while success latency stays 200 ms. |
| [02-micrometer-and-otel-metrics](02-micrometer-and-otel-metrics/) | The OpenTelemetry API pushed over OTLP into Prometheus 3's receiver: every instrument lands under the predicted name (`orders.placed` {order} -> `orders_placed_total`); delta temporality is dropped; one Micrometer counter pushed and scraped shows the same value. |
| [03-histograms-percentiles-and-exemplars](03-histograms-percentiles-and-exemplars/) | Averaging per-instance p99s is 40.1% low on a fleet with one degraded instance; merged classic buckets are +3.4%, an exponential (native) histogram +0.5%; Prometheus's `histogram_quantile` matches the Python arithmetic to 1e-9; exemplars carry real trace ids. |
| [04-cardinality-traps](04-cardinality-traps/) | Raw paths and user ids as labels: 40,000 series (about 156 MiB in Prometheus) for 5,000 requests, against 168 with templates and a bounded tenant label; `sample_limit` makes Prometheus reject the exploding target and keep the fixed one. |
| [05-promql-and-recording-rules](05-promql-and-recording-rules/) | Multi-window burn-rate alerts generated from an SLO (Python and Java emit the same file), linted for valid-but-wrong PromQL, unit-tested with `promtool test rules` (four scenarios), and firing in a real Prometheus against a real app. |
| [06-dashboards-as-code](06-dashboards-as-code/) | A Grafana dashboard generated from code, validated against the metrics the services really expose, provisioned into Grafana 13.3.3, with every panel returning data through Grafana's query API. |

```bash
make -C ../.. test SECTION=observability/metrics        # every Python test (integration needs Docker)
make -C ../.. coverage SECTION=observability/metrics    # unit + regression with the 90% gate
make -C ../.. java SECTION=observability/metrics        # every Java module, 90% line coverage each
```

CI: [.github/workflows/metrics.yml](../../.github/workflows/metrics.yml). promtool comes from the pinned Prometheus
release in CI and from the pinned image locally when it is not installed.
