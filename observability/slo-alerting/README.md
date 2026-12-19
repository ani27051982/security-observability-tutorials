# SLOs and alerting

Author: Animesh Kumar Dubey

Three lessons that take a service from "99.9% available" as a sentence to pages that arrive when the
budget is really burning, stop when it is over, and reach the right people. Each lesson has a Python and
a Java version; `promtool` and `amtool` from the pinned Prometheus v3.17.0 and Alertmanager v0.35.1
images test the rules and the routing.

| Lesson | What you build | What the tests prove |
|---|---|---|
| [01-slis-slos-and-error-budgets](01-slis-slos-and-error-budgets/) | SLIs, error budgets and burn rates from request data, and an error budget policy (freeze, page, slow-down, ticket, caution) replayed over 75 days | Python and Java give identical reports and decisions; a real Prometheus's recording rules give the same remaining budget (-19 at 2% errors) as the library |
| [02-multi-window-burn-rate-alerts](02-multi-window-burn-rate-alerts/) | The SRE workbook's 1h/5m (14.4x) and 6h/30m (6x) alerts generated from a spec, plus a simulator | `promtool test rules` for fast burn, slow burn, outage reset and no alert; both generators produce the committed file byte for byte; a real Prometheus pages within 60 s and resets within 30 s |
| [03-synthetic-checks](03-synthetic-checks/) | A prober (HTTP check and create-then-read journey) with blackbox-exporter metrics and a success-rate SLI, alert rules and Alertmanager routing | each failure mode gets its own reason; `amtool` verifies every route; app down to webhook on the right two receivers; ProberDown inhibits blind alerts; our prober agrees with the real blackbox exporter |

Run everything: `make test SECTION=observability/slo-alerting` and `make java SECTION=observability/slo-alerting`
from the repository root. Put `promtool` and `amtool` on your PATH for the rule tests (the workflow copies
them out of the pinned images). The [capstone](../../capstone/secured-observed-orders/) applies all three
to a secured service.
