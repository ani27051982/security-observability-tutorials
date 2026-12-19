"""The four golden signals (and RED/USE) as PromQL, written once and used by the tests and the dashboards.

Author: Animesh Kumar Dubey

Every query aggregates ``by (job)`` so the Python and the Java service come out as two series of one query.
Latency is measured on successful requests only: fast failures would otherwise pull it down during an outage.
"""

from __future__ import annotations

from prometheus_client import CollectorRegistry

WINDOW = "1m"

SIGNALS = {
    "traffic": f"sum by (job) (rate(http_server_requests_seconds_count[{WINDOW}]))",
    "errors": (f'sum by (job) (rate(http_server_requests_seconds_count{{outcome="SERVER_ERROR"}}[{WINDOW}]))'
               f" / sum by (job) (rate(http_server_requests_seconds_count[{WINDOW}]))"),
    "latency_p99": (f'histogram_quantile(0.99, sum by (job, le) '
                    f'(rate(http_server_requests_seconds_bucket{{outcome="SUCCESS"}}[{WINDOW}])))'),
    "utilization": "max by (job) (db_pool_connections_active / db_pool_connections_max)",
    "saturation": "max by (job) (db_pool_connections_pending)",
    "pool_errors": f"sum by (job) (rate(db_pool_connections_timeout_total[{WINDOW}]))",
}


def sample(registry: CollectorRegistry, name: str, **labels: str) -> float:
    """Sum of a sample over every series whose labels include ``labels`` (0 when absent)."""
    total = 0.0
    for metric in registry.collect():
        for s in metric.samples:
            if s.name == name and all(s.labels.get(k) == v for k, v in labels.items()):
                total += s.value
    return total


def mean_latency(registry: CollectorRegistry, **labels: str) -> float:
    count = sample(registry, "http_server_requests_seconds_count", **labels)
    return sample(registry, "http_server_requests_seconds_sum", **labels) / count if count else 0.0
