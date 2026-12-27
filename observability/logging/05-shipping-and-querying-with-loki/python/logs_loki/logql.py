"""Build LogQL from user input without letting the input change the query.

Author: Animesh Kumar Dubey

A log-search feature ("show me the logs of my order") puts user input into a query. LogQL label filters
accept ``and``/``or``, so a naive f-string lets ``x" or customer_id=~".+`` turn "my order" into "everyone's orders":
the same class of bug as SQL injection, against your log store. Every value here goes through
``quote()``, which produces a LogQL double-quoted string literal, and every name is checked against the
label-name grammar.
"""

from __future__ import annotations

import re

LABEL_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def quote(value: str) -> str:
    """A LogQL (Go) double-quoted string literal: backslash, quote and control characters escaped."""
    out = []
    for ch in str(value):
        if ch in ('"', "\\"):
            out.append("\\" + ch)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\x{ord(ch):02x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def name(label: str) -> str:
    if not LABEL_NAME.fullmatch(label):
        raise ValueError(f"not a label name: {label!r}")
    return label


def selector(**labels: str) -> str:
    """``{service_name="checkout-py"}``: equality matchers only; at least one is required."""
    if not labels:
        raise ValueError("a stream selector needs at least one label")
    return "{" + ", ".join(f"{name(k)}={quote(v)}" for k, v in sorted(labels.items())) + "}"


def logs(stream: dict[str, str], contains: str | None = None, **fields: str) -> str:
    """Log query: a stream selector, an optional line filter, then equality filters on structured metadata."""
    query = selector(**stream)
    if contains is not None:
        query += f" |= {quote(contains)}"
    for key, value in sorted(fields.items()):
        query += f" | {name(key)}={quote(value)}"
    return query


def count_by(field: str, stream: dict[str, str], window: str = "10m", **fields: str) -> str:
    """Metric query: lines per value of ``field`` over ``window``, e.g. errors per level."""
    if not re.fullmatch(r"\d+[smhd]", window):
        raise ValueError(f"not a duration: {window!r}")
    return f"sum by ({name(field)}) (count_over_time({logs(stream, **fields)} [{window}]))"


def naive_order_query(service: str, customer: str, order_id: str) -> str:
    """The vulnerable version, kept for the tests: user input pasted into the query.

    ``customer`` stands for the signed-in customer (trusted; this demo has no login and takes it from the query string),
    ``order_id`` comes from the URL (not trusted). With
    ``order_id = 'x" or customer_id=~".+'`` the filter reads ``customer_id="c-1" and order_id="x" or
    customer_id=~".+"``; ``and`` binds tighter than ``or``, so every customer's lines match.
    """
    return f'{{service_name="{service}"}} | customer_id="{customer}" and order_id="{order_id}"'
