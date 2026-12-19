"""Regression: the exact LogQL the builder produces for hostile inputs, and the shape of a shipped line.

Author: Animesh Kumar Dubey
"""
import io
import json

from fastapi.testclient import TestClient
from testkit import golden

from logs_loki import logql
from logs_loki.app import configure, create_app

INPUTS = ["o-1", 'x" or customer_id=~".+', "o-1\"} |= \"", "back\\slash", "new\nline", "tab\tand\x07bell", "ünïcødé"]


def test_queries_for_hostile_inputs():
    golden(__file__, "logql_queries.json", {
        value: {"naive": logql.naive_order_query("checkout-py", "c-1", value),
                "safe": logql.logs({"service_name": "checkout-py"}, customer_id="c-1", order_id=value)}
        for value in INPUTS})


def test_shipped_line_shape():
    out = io.StringIO()
    configure(out)
    TestClient(create_app("http://loki:3100")).get("/checkout", params={"customer": "c-1", "order_id": "o-2", "fail": True})
    line = json.loads(out.getvalue().splitlines()[0])
    golden(__file__, "line_shape.json", {k: (v if k not in ("timestamp", "trace_id") else type(v).__name__)
                                         for k, v in line.items()})
