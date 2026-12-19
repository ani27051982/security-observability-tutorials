"""A small Loki HTTP client: query_range for log lines, query for metric results, labels for the index.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass


@dataclass
class Line:
    labels: dict[str, str]  # stream labels plus structured metadata, as Loki returns them
    ts_ns: int
    body: str


class Loki:
    def __init__(self, base: str, timeout: float = 10):
        self.base, self.timeout = base.rstrip("/"), timeout

    def _get(self, path: str, **params) -> dict:
        url = f"{self.base}{path}?{urllib.parse.urlencode(params)}"
        with urllib.request.urlopen(url, timeout=self.timeout) as r:
            return json.loads(r.read())

    def query_range(self, logql: str, minutes: int = 30, limit: int = 1000) -> list[Line]:
        now = time.time_ns()
        data = self._get("/loki/api/v1/query_range", query=logql, limit=limit, direction="forward",
                         start=now - minutes * 60 * 10**9, end=now + 60 * 10**9)
        return parse_streams(data)

    def query(self, logql: str) -> dict[str, float]:
        """Instant metric query; returns {"label=value,...": number}."""
        data = self._get("/loki/api/v1/query", query=logql, time=time.time_ns() + 60 * 10**9)
        return parse_vector(data)

    def labels(self) -> list[str]:
        return self._get("/loki/api/v1/labels")["data"]


def parse_streams(data: dict) -> list[Line]:
    lines = []
    for stream in data["data"]["result"]:
        for ts, body in stream["values"]:
            lines.append(Line(stream["stream"], int(ts), body))
    return sorted(lines, key=lambda line: line.ts_ns)


def parse_vector(data: dict) -> dict[str, float]:
    out = {}
    for sample in data["data"]["result"]:
        key = ",".join(f"{k}={v}" for k, v in sorted(sample["metric"].items()))
        out[key] = float(sample["value"][1])
    return out
