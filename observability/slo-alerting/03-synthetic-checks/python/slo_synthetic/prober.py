"""The prober service: probes every check on a schedule and serves the results to Prometheus.

Author: Animesh Kumar Dubey

* ``GET /probe?target=<check>``  run one check now; blackbox-exporter metrics (multi-target pattern)
* ``GET /metrics``               prober-wide counters: the success-rate SLI
* ``GET /results``               the last result of every check, as JSON

Settings: ``TARGET_URL`` (the app under test), ``PROBES_FILE``, ``PROBE_INTERVAL_S`` (overrides
the file). Run: ``uvicorn slo_synthetic.prober:app`` from the lesson's ``python/`` folder.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
from dataclasses import asdict
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST

from .checks import Config, ProbeResult, load, run
from .metrics import ProberMetrics, probe_text

PROBES_FILE = Path(os.environ.get("PROBES_FILE", Path(__file__).resolve().parents[2] / "probes.yaml"))


def create_app(config: Config | None = None, client: httpx.Client | None = None, schedule: bool = True) -> FastAPI:
    config = config or load(PROBES_FILE, os.environ.get("TARGET_URL", "http://127.0.0.1:8080"))
    interval = float(os.environ.get("PROBE_INTERVAL_S", config.interval_s))
    client = client or httpx.Client()
    metrics = ProberMetrics([c.name for c in config.checks])
    last: dict[str, ProbeResult] = {}

    def probe_all() -> None:
        for check in config.checks:
            r = run(client, config, check)
            metrics.record(r)
            last[check.name] = r

    async def loop() -> None:
        while True:
            await asyncio.to_thread(probe_all)
            await asyncio.sleep(interval)

    @contextlib.asynccontextmanager
    async def lifespan(_app):
        task = asyncio.create_task(loop()) if schedule else None
        yield
        if task:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title="synthetic prober", lifespan=lifespan)
    app.state.probe_all = probe_all

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/probe", response_class=PlainTextResponse)
    def probe(target: str):
        try:
            check = config.check(target)
        except KeyError:
            raise HTTPException(404, f"unknown check {target}")
        return probe_text(run(client, config, check))

    @app.get("/metrics")
    def prom_metrics():
        return Response(metrics.text(), media_type=CONTENT_TYPE_LATEST)

    @app.get("/results")
    def results():
        return {name: asdict(r) for name, r in sorted(last.items())}

    return app


app = create_app()
