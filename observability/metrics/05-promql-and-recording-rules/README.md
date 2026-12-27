# PromQL and recording rules: SLO burn-rate alerts as code, unit-tested with promtool

Author: Animesh Kumar Dubey

> **promtool and Prometheus v3.17.0**; a Python 3.13 rule generator and linter, the same generator in Java 21
> (SnakeYAML). `make test` (integration needs Docker), `make promtool`, `make java`, `make rules` to regenerate.

Builds on [01-red-use-and-golden-signals](../01-red-use-and-golden-signals/) (the metric names; the integration test
scrapes that lesson's app) and [03-histograms-percentiles-and-exemplars](../03-histograms-percentiles-and-exemplars/)
(why the linter rejects averaged quantiles). Next: [06-dashboards-as-code](../06-dashboards-as-code/) draws these
recordings. Related in engineering-tutorials:
[latency percentiles and capacity planning](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/scalability/latency-percentiles-capacity-planning).

![slo.py and SloRules.java generate the same rules file with ten recording rules and two burn-rate alerts; lint.py catches valid but wrong PromQL; promtool checks and unit-tests the file; a real Prometheus fires the page against a real app](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  S[SLO: OrdersAvailability<br/>job orders, 99.9%] --> G[slo.py / SloRules.java]
  G --> R[rules/slo-rules.yml<br/>10 recordings, 2 alerts]
  L[lint.py] --> R
  R --> C[promtool check rules]
  R --> T[promtool test rules<br/>fast burn, within budget, slow burn, zero errors]
  R --> P[Prometheus 3.17 + orders app<br/>10% errors: page fires]
```

## The problem

Alert rules are code that only runs during incidents, which is the worst time to find out it is wrong. Typical failures:

* **Threshold alerts on the error ratio** ("errors > 1% for 5 minutes") page at 3 a.m. for a blip and miss a slow leak
  that burns the month's budget in four days. Multi-window, multi-burn-rate alerts fix both: page when the budget
  burns 14.4x too fast over 1 hour **and** over the last 5 minutes (2% of a 30-day budget gone, and still happening),
  open a ticket for 3x over a day.
* **Valid PromQL that is wrong.** `promtool check rules` accepts `rate()` of a gauge, `histogram_quantile` over a `sum`
  that dropped `le`, `avg()` of a quantile, a `rate` over `[30s]` with a 15 s scrape. Each returns a number; none is
  the number you meant.
* **Untested rules.** A typo in a label matcher (`job="order"`) makes an alert that never fires and never errors.
  `promtool test rules` feeds synthetic series and asserts which alerts fire when.

The burn rates and what each alert means, checked by `test_burn_rates_spend_the_documented_share_of_a_30_day_budget`:

| severity | long window | short window | burn rate | 30-day budget spent when it fires |
|---|---|---|---|---|
| page | 1h | 5m | 14.4 | 2% |
| page | 6h | 30m | 6 | 5% |
| ticket | 1d | 2h | 3 | 10% |
| ticket | 3d | 6h | 1 | 10% |

## When to use it and when not to

**Burn-rate alerts** for every user-facing SLO with enough traffic (at least a few requests a minute). **Recording
rules** for anything a dashboard or alert evaluates often over long ranges (`ratio_rate3d` is expensive to compute on
every refresh) and to give queries stable names.

**Not** for low-traffic services, where one failed request is a 10% error ratio: use a minimum-request condition or
synthetic probes. **Not** for causes (CPU, queue depth): alert on symptoms users feel, dashboard the causes.

## Requirements

**Functional (unit tests)**

- The committed [rules/slo-rules.yml](rules/slo-rules.yml) is exactly what the generator produces (`make rules`).
- `promtool check rules` finds 12 rules; `promtool test rules` passes four scenarios
  ([slo-rules-test.yml](tests/promtool/slo-rules-test.yml)): 2% errors page within the hour (and are still pending at
  2 minutes), 0.05% errors never alert in 10 hours, 0.5% errors open a ticket and do not page, and a service with no
  errors at all records error ratios of 0 instead of no data.
- The linter flags `rate` of a non-counter, a short range, `histogram_quantile` without `le`, averaged quantiles and
  recording names outside `level:metric:operations`; the generated rules lint clean.

**Non-functional (integration, regression and Java tests)**

- Prometheus 3.17 loads the rules, scrapes the real orders app while 1 request in 10 fails, records an error ratio of
  0.07 to 0.13 and fires the fast-burn page (with `for: 0s` for speed); the ticket alert is pending.
- The alert expressions for 99.9% and 99.5% objectives are a golden file.
- The Java generator's output parses to the same structure as the committed file.

## How it works

**One SLO, generated rules** ([slo.py](python/metrics_promql/slo.py)):

```python
def alert_rules(slo, page_for="2m", ticket_for="15m"):
    for severity in ("page", "ticket"):
        conditions = [f'({ratio(long)}{{slo="{slo.name}"}} > ({burn} * {slo.budget}) and '
                      f'{ratio(short)}{{slo="{slo.name}"}} > ({burn} * {slo.budget}))'
                      for sev, long, short, burn in BURN_ALERTS if sev == severity]
        ...
```

which renders as

```promql
(slo:sli_error:ratio_rate1h{slo="OrdersAvailability"} > (14.4 * 0.001) and slo:sli_error:ratio_rate5m{slo="OrdersAvailability"} > (14.4 * 0.001))
or
(slo:sli_error:ratio_rate6h{slo="OrdersAvailability"} > (6.0 * 0.001) and slo:sli_error:ratio_rate30m{slo="OrdersAvailability"} > (6.0 * 0.001))
```

**Rule unit tests** ([slo-rules-test.yml](tests/promtool/slo-rules-test.yml)) describe traffic as counter series and say
which alerts are firing at which time:

```yaml
- series: 'http_server_requests_seconds_count{job="orders",outcome="SERVER_ERROR"}'
  values: '0+20x120'            # 20 errors a minute next to 980 successes: 2%
alert_rule_test:
  - eval_time: 1h
    alertname: OrdersAvailabilityErrorBudgetBurnFast
    exp_alerts: [{exp_labels: {severity: page, slo: OrdersAvailability}, ...}]
```

**The linter** ([lint.py](python/metrics_promql/lint.py)) is a handful of regular expressions over each rule's `expr`;
it is not a parser, and it does not need to be one to catch the four mistakes above in review.

**Java** ([SloRules.java](java/src/main/java/dev/animesh/secobs/metrics/promql/SloRules.java)) builds the same maps and
dumps them with SnakeYAML; the test loads both files and compares the structures.

## Run it

```bash
make rules          # regenerate rules/slo-rules.yml
make promtool       # check + unit-test the rules (local promtool, or the pinned image)
make test && make java
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| [test_promql_unit.py](tests/unit/test_promql_unit.py) | unit | committed = generated; promtool check (12 rules) and promtool test (4 scenarios); budget arithmetic; linter findings |
| [slo-rules-test.yml](tests/promtool/slo-rules-test.yml) | promtool | fast burn pages, within budget is quiet, slow burn tickets without paging, zero errors record 0 |
| [test_promql_regression.py](tests/regression/test_promql_regression.py) | regression | alert expressions for 99.9% and 99.5% |
| [test_promql_integration.py](tests/integration/test_promql_integration.py) | integration | a real Prometheus with the rules and a real app at 10% errors: ratio recorded, page firing, ticket pending, 12 rules loaded |
| [SloRulesTest.java](java/src/test/java/dev/animesh/secobs/metrics/promql/SloRulesTest.java) | Java | same structure as the committed file |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| A matcher typo: the alert never fires | the promtool scenarios would fail | rule unit tests in CI |
| Paging on blips | the short window must also exceed the burn rate | multi-window alerts |
| Missing slow leaks | the 0.5% scenario opens a ticket after hours | the 1d/2h and 3d/6h ticket alerts |
| `rate()` of a gauge, ranges shorter than 4 scrapes | linter findings | lint in CI next to promtool |
| Averaged quantiles in recordings | linter finding | record buckets (`sum by (le)`), compute quantiles last |
| An error ratio with no errors is empty, not 0 | the zero-errors scenario | `(errors or total * 0) / total`, in the SLO ratios too: "budget left" needs a number |
| Rules drift from the generator | `test_committed_rules_are_generated` | generate, commit, test |

## Real-world notes

- **Sloth and Pyrra** generate exactly this kind of rule set from an SLO spec; the generator here is the same idea
  in under 100 lines, so every line of the output is understood.
- **Alert on budget, report on budget.** The same recordings feed an error-budget dashboard (lesson 06): the share of
  the month's budget left is `1 - (slo:sli_error:ratio_rate30d / budget)` with a 30-day recording.
- **Rule evaluation is not free.** Long-window recordings on high-cardinality series are a common cause of slow rule
  groups; record from already-aggregated series and watch `prometheus_rule_group_last_duration_seconds`.
