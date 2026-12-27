# Cardinality traps: a label explosion measured in series, and the fixes

Author: Animesh Kumar Dubey

> Python 3.13 with prometheus_client 0.27; Java 21 with Spring Boot 4.2.1 and Micrometer 1.18 (`MeterFilter`);
> **Prometheus v3.17.0** with `sample_limit` in the integration test. `make test` (integration needs Docker), `make java`.

Builds on [01-red-use-and-golden-signals](../01-red-use-and-golden-signals/) (route templates) and
[03-histograms-percentiles-and-exemplars](../03-histograms-percentiles-and-exemplars/) (a histogram multiplies every label
set by its buckets). The log-side version of the same mistake is labels in Loki,
[logging/05](../../logging/05-shipping-and-querying-with-loki/). Related in engineering-tutorials: the
[rate-limiting metrics](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/rate-limiting/metrics) package.

![Naive labels (path, user_id, status) grow with traffic and a sample_limit makes the scrape fail; route templates and a bounded tenant label give 168 series whatever the traffic](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)). The numbers come from
[tests/regression/golden/cardinality.json](tests/regression/golden/cardinality.json).*

```mermaid
flowchart LR
  R[GET /users/u-17/orders/o-3] --> N[naive: path, user_id, status<br/>one new label set per user and order]
  R --> F[fixed: route template, status class,<br/>tenant capped at 20 + __other__]
  N -->|x 8 series per histogram label set| X[40,000 series]
  F --> Y[168 series]
  X -->|sample_limit 1000| U[up = 0: scrape rejected]
```

## The problem

Prometheus stores one time series per distinct combination of label values, and a histogram with 5 buckets is 8
series per combination (5 buckets, `+Inf`, `_sum`, `_count`). Label a request histogram with the raw path and the user
id and every new user creates 8 series, forever (until they go stale). The regression test sends the same traffic to
both versions:

| traffic | naive series | naive /metrics size | Prometheus memory (4 KiB per series) | fixed series |
|---|---|---|---|---|
| 500 requests, 500 users | 4,000 | 401 KB | 15.6 MiB | 168 |
| 2,000 requests, 2,000 users | 16,000 | 1.6 MB | 62.5 MiB | 168 |
| 5,000 requests, 2,000 users | **40,000** | **4.1 MB** | **156.2 MiB** | **168** |

That is one endpoint on one instance. Multiply by pods and endpoints and the Prometheus server runs out of memory, every
scrape ships megabytes, and queries over the metric time out. The fixed version's 168 series do not move with traffic.

## When to use it and when not to

**Labels** are for dimensions you aggregate or filter by, with a small, known set of values: route template, method,
status class, region, tenant tier. **Never labels**: user ids, order ids, emails, raw paths, full URLs, query strings,
trace ids, timestamps, error messages. Those go to logs and traces (where they are searchable) or to exemplars.

When a label is legitimately open-ended (tenants of a SaaS) cap it: the top N values and `__other__`, and put
per-tenant detail in a system built for it (logs, a billing pipeline).

## Requirements

**Functional (unit tests)**

- Naive series grow linearly with users (800 for 100 users, 3,200 for 400); fixed series are 168 regardless.
- `CardinalityGuard(2)` passes the first two distinct values and reports the rest as `__other__`, counting overflows.
- The fixed labels are the route template, the status class (`2xx`, `4xx`) and the guarded tenant; unknown paths share
  `route="UNKNOWN"`, and a request that crashes is counted as a 500 (`5xx`).

**Non-functional (integration, regression and Java tests)**

- Prometheus 3.17 with `sample_limit: 1000`: the naive target is `up == 0` with `sample limit exceeded`, the fixed one
  `up == 1` with 168 samples; an unlimited job on the naive app stores 2,400 series for 300 users.
- The cost table above is a golden file.
- Java: a per-user tag makes 2,000 meters for 2,000 users; `MeterFilter.maximumAllowableTags` keeps 20 tenants;
  Spring's `uri` tag is the template `/users/{userId}/orders/{orderId}`.

## How it works

**The only difference is which values become labels** ([app.py](python/metrics_cardinality/app.py)):

```python
if mode == "naive":
    latency.labels(path, user, str(status)).observe(seconds)
else:
    latency.labels(route, status_class(status), guard(tenant)).observe(seconds)
```

**Bounding an open label** with a guard that admits the first N values:

```python
def __call__(self, value):
    if value in self.seen: return value
    if len(self.seen) < self.limit:
        self.seen.add(value); return value
    self.overflowed += 1
    return OVERFLOW          # "__other__"
```

**Java: a MeterFilter** ([MetricsConfig](java/src/main/java/dev/animesh/secobs/metrics/cardinality/MetricsConfig.java)):

```java
MeterFilter.maximumAllowableTags("orders.lookups", "tenant", limit, MeterFilter.deny());
```

The two caps differ in what happens to the 21st tenant. Python's guard counts it under `__other__`, so a sum over all
tenants stays right. `MeterFilter.deny()` gives that tenant a meter that records nothing: the memory is safe, and the sum is
too low from then on. Keep an uncapped counter without the tenant next to it if you need the total.

**Prometheus protects itself** with per-scrape limits in the scrape config: `sample_limit` rejects the whole scrape
when a target exposes too many samples (you lose that target's data, not the server), `label_limit` and
`label_value_length_limit` catch long or many labels.

## Run it

```bash
MODE=naive make run-python
for i in $(seq 500); do curl -s -H "x-user-id: u-$i" localhost:8000/users/u-$i/orders/o-1 >/dev/null; done
curl -s localhost:8000/metrics | grep -c '^http_requests_seconds'      # 4,000
make test && make java
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| [test_cardinality_unit.py](tests/unit/test_cardinality_unit.py) | unit | linear growth naive, constant fixed; the guard; template and class labels; crashes counted as 500 |
| [test_cardinality_regression.py](tests/regression/test_cardinality_regression.py) | regression | the table above |
| [test_cardinality_integration.py](tests/integration/test_cardinality_integration.py) | integration | Prometheus 3.17's `sample_limit` fails the naive scrape (`up == 0`, `sample limit exceeded`) and keeps the fixed one; 2,400 series stored without the limit |
| [CardinalityTest.java](java/src/test/java/dev/animesh/secobs/metrics/cardinality/CardinalityTest.java) | Java | 2,000 meters per-user vs 20 capped tenants; the `uri` tag is a template |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| Raw paths as labels | one label set per user and order | route templates (`request.scope["route"]`, Spring's `uri`) |
| User or request ids as labels | 2,000 meters for 2,000 users (Java) | logs, traces, exemplars |
| An open label that matters (tenant) | 50 tenants, 20 kept | top-N plus `__other__`; a MeterFilter in Java |
| One service takes Prometheus down | the naive scrape is rejected, Prometheus is fine | `sample_limit` (and `label_limit`) on every scrape job |
| `sample_limit` hides the cause | the target is simply `up == 0` | alert on `up == 0` and read `lastError` on the targets page |
| Histograms multiply everything | 8 series per label set here | fewer buckets, or native histograms (one series per label set) |

## Real-world notes

- **Cardinality budgets per team**, enforced at the scrape (`sample_limit`) or in the pipeline (the Collector's
  `filter` and `transform` processors, Grafana Mimir's per-tenant series limits), turn an outage into a ticket.
- **Find the culprit** with `topk(10, count by (__name__)({__name__=~".+"}))` and Prometheus' TSDB status page, which
  lists the label names with the most values.
- **Kubernetes labels are a classic trap**: pod names, container ids and image digests change on every deploy, so a
  metric labelled by pod name gains a new set of series with every rollout (series churn), even with steady traffic.
