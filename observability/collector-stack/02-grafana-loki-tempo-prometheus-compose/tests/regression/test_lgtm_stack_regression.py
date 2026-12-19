"""Regression: the stack's inventory (images, ports, pipelines, datasource links) vs a golden file.

Author: Animesh Kumar Dubey
"""
from pathlib import Path

from testkit import golden

from collector_lgtm_stack import stack

LESSON = Path(__file__).resolve().parents[2]


def test_stack_inventory():
    compose = stack.load(LESSON / "compose.yaml")
    otel = stack.load(LESSON / "configs/otelcol.yaml")
    golden(__file__, "stack_inventory.json", {
        "images": {n: s["image"] for n, s in sorted(compose["services"].items())},
        "published_ports": {n: s.get("ports", []) for n, s in sorted(compose["services"].items())},
        "pipelines": {n: {"processors": p["processors"], "exporters": p["exporters"]}
                      for n, p in otel["service"]["pipelines"].items()},
        "datasource_links": sorted(map(list, stack.datasource_links(stack.load(LESSON / "configs/grafana/datasources.yaml")))),
    })
