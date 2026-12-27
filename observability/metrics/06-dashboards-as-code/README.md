# Dashboards as code: Grafana JSON generated, validated in tests, provisioned into a real Grafana

Author: Animesh Kumar Dubey

> Python 3.13 (a small builder and validator, no dependencies beyond PyYAML), Java 21 (Jackson 3); **Grafana 13.3.3**
> with file provisioning and **Prometheus v3.17.0** in the integration test. `make test` (integration needs Docker),
> `make java`, `make dashboards` to regenerate.

Builds on [01-red-use-and-golden-signals](../01-red-use-and-golden-signals/) (the metric contract every query is checked
against; the integration test runs that app) and [05-promql-and-recording-rules](../05-promql-and-recording-rules/) (the
recording rules the stat panels use). Related in engineering-tutorials:
[latency percentiles and capacity planning](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/scalability/latency-percentiles-capacity-planning).

![builder.py and DashboardBuilder.java produce the same red-overview.json; validate.py checks ids, grid, data source, metrics and variables; Grafana 13.3 provisions the data source and the dashboard and every panel returns data through its query API](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  B[builder.py / DashboardBuilder.java] --> J[dashboards/red-overview.json]
  C[lesson 01 metric contract<br/>lesson 05 recording rules] --> V[validate.py]
  J --> V
  J --> G[Grafana 13.3<br/>provisioning: data source uid prometheus]
  P[Prometheus 3.17<br/>orders app + recording rules] --> G
  G --> Q[/api/ds/query: every panel has data/]
```

## The problem

Dashboards built by clicking break silently. A metric is renamed (lesson 02 showed how easily that happens between
Micrometer and OpenTelemetry) and a panel says "No data"; someone copies a dashboard and two versions drift; the data
source is recreated with a new uid and every panel points at nothing. None of it is reviewed, because a 2,000-line JSON
export is unreadable in a pull request. Three fixes, each tested here:

* **Generate** the JSON from a few lines of code, and commit the output: the diff of a change is the panel that
  changed ([panels.json](tests/regression/golden/panels.json) is what a reviewer reads).
* **Validate** what Grafana will not: unique panel ids, panels inside the 24-column grid and not overlapping, the
  provisioned data source uid, defined variables, and **every metric name in every query exists**, checked against
  lesson 01's metric contract and lesson 05's recording rules. `test_validator_catches_the_usual_breakage` breaks a
  dashboard six ways and gets six findings.
* **Provision**: Grafana loads the data source and the dashboard from files at start, read-only in the UI, so what runs
  is what is in git. The integration test then asks Grafana itself to run every panel's query.

The integration test also found a real dashboard bug: with no errors at all, `errors / total` has no series, so the
"Error ratio" panel said **No data** on a healthy service, which reads like an outage. The recording rule in lesson 05
now uses `(errors or total * 0) / total`, and a promtool scenario keeps it that way.

The same `or` in the wrong place hides data. The panel "Pool saturation and timeouts" was one query, `pending or
rate(timeouts)`. `or` adds a series from the right only when the left has none with the same labels, and the pending gauge
always exists, so the panel never showed a timeout. It now has two queries.

## When to use it and when not to

**Use it** for the dashboards on-call engineers rely on (one per service, the golden signals, the SLO), and for any
dashboard copied across services or environments: one builder, many dashboards.

**Do not** generate exploratory dashboards; click them together, and promote the ones that prove useful into code.
For large estates use a maintained builder (Grafana's Foundation SDK, Grafonnet, the Terraform provider); the
builder here is deliberately small so the format is visible.

## Requirements

**Functional (unit tests)**

- The committed [red-overview.json](dashboards/red-overview.json) equals the builder's output.
- Six panels on a 2 x 3 grid of 12 x 8 cells; schema version 41; a `job` variable from
  `label_values(http_server_requests_seconds_count, job)`.
- `validate()` returns nothing for the generated dashboard and finds duplicate ids, overlaps, panels outside the grid,
  unknown metrics, undefined variables and a wrong data source uid in a broken one.
- `metric_names()` extracts metric names from PromQL, ignoring functions, label matchers, ranges, groupings and
  `$variables`.

**Non-functional (integration, regression and Java tests)**

- Grafana 13.3.3 starts with the provisioning folder, finds the dashboard by uid and by search, and every panel's query
  (with `$job` set to all jobs) returns data through `/api/ds/query` from a Prometheus that scrapes lesson 01's real
  app and evaluates lesson 05's rules.
- The panels' titles, types, positions and queries are a golden file.
- The Java builder's tree equals the committed JSON; its grid has no overlaps.

## How it works

**Panels as data** ([builder.py](python/metrics_dashboards/builder.py)):

```python
Panel("p99 latency of successful requests",
      'histogram_quantile(0.99, sum by (job, le) (rate(http_server_requests_seconds_bucket'
      '{job=~"$job", outcome="SUCCESS"}[$__rate_interval])))', unit="s", legend="{{job}}"),
```

Position, ids, data source and thresholds come from the builder, never from the person writing a panel, so they are
consistent by construction. `$__rate_interval` lets Grafana pick a range of at least four scrape intervals (the
provisioned data source declares `timeInterval: 1s`).

**Checking queries against what exists** ([validate.py](python/metrics_dashboards/validate.py),
[catalog.py](python/metrics_dashboards/catalog.py)):

```python
def known_metrics():
    names = {sample for family in json.loads(CONTRACT.read_text()).values() for sample in family["samples"]}
    for group in yaml.safe_load(RULES.read_text())["groups"]:
        names |= {r["record"] for r in group["rules"] if "record" in r}
```

If lesson 01 renames a metric, its golden contract changes, and this lesson's unit test fails before any dashboard
ships.

**Provisioning** ([provisioning/](provisioning/)): a data source with a fixed `uid: prometheus` (the dashboards reference
the uid, not the name) and a file provider for `/var/lib/grafana/dashboards` with `allowUiUpdates: false`.

## Run it

```bash
make dashboards                                  # regenerate the JSON
PROMETHEUS_URL=http://127.0.0.1:9090 make grafana   # Grafana on :3000 (admin / admin on first start)
make test && make java
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| [test_dashboards_unit.py](tests/unit/test_dashboards_unit.py) | unit | committed = generated; the dashboard validates; six kinds of breakage are caught; metric-name extraction |
| [test_dashboards_regression.py](tests/regression/test_dashboards_regression.py) | regression | every panel's title, type, position and query |
| [test_dashboards_integration.py](tests/integration/test_dashboards_integration.py) | integration | Grafana 13.3.3 provisions the data source and dashboard; every query of every panel returns data from the real app via Grafana |
| [DashboardBuilderTest.java](java/src/test/java/dev/animesh/secobs/metrics/dashboards/DashboardBuilderTest.java) | Java | the Java tree equals the committed JSON; no grid overlaps |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| A renamed metric empties a panel | unknown-metric finding against lesson 01's contract | validate queries against what services expose |
| "No data" when there are no errors | the integration test failed on the error-ratio panel until lesson 05's rule changed | `(errors or total * 0) / total` |
| A recreated data source breaks every panel | wrong-uid finding | provision the data source with a fixed uid |
| `a or b` to put two metrics in one panel | the timeouts were never drawn | one query per metric |
| Overlapping or off-grid panels after an edit | overlap and grid findings | compute positions in the builder |
| Undefined variables (`$service` copied from another dashboard) | undefined-variable finding | validate variables against `templating` |
| UI edits drift from git | `allowUiUpdates: false` | change the code, regenerate, review |

## Real-world notes

- **One builder, many services.** The same function with a different `job` and SLO produces each service's dashboard;
  teams that do this have one dashboard per service that looks the same everywhere, which matters at 3 a.m.
- **Grafana's own tooling** (the Foundation SDK in Go, TypeScript, Python and Java; Grafonnet; the Terraform provider)
  generates the same JSON with typed panels; the validation ideas here apply unchanged on top of them.
- **Dashboards are not alerts.** The request panels here have recording rules and burn-rate alerts behind them in lesson
  05; a dashboard nobody looks at should not be the only place a problem is visible. The pool panels show a cause, and are
  there to be read once an alert has fired.
