"""Integration: the whole stack in Docker Compose, attacked and faulted for real.

Author: Animesh Kumar Dubey

Builds both service images, starts Keycloak, the Collector, Prometheus, Jaeger and Loki, then
for each service (Python and Java):

1. Keycloak tokens work, and injected errors and latency fire the right SLO alert (rules loaded
   with every window divided by 60) and leave error and slow traces in Jaeger, linked from
   Prometheus exemplars;
2. the attack script's IDOR, injection, token tampering and brute force are all blocked;
3. every attack shows up in Loki as a security event, with no PII, and a log line's trace id
   finds its trace in Jaeger; Keycloak locked the guessed account and recorded the failures.

About 6 minutes on a laptop, most of it image builds and Keycloak's start.
"""

import datetime
import json
import os
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from pathlib import Path

import httpx
import pytest
from testkit import docker_build, free_port, need, sh, wait_http

LESSON = Path(__file__).resolve().parents[2]
ROOT = LESSON.parents[1]
SERVICES = ["orders-python", "orders-java"]
SHORTER = {"[5m]": "[5s]", "[30m]": "[30s]", "[1h]": "[1m]", "[6h]": "[6m]",
           "for: 2m": "for: 2s", "for: 15m": "for: 15s", "for: 1m": "for: 1s"}
PASSWORD = "dev-only-not-a-secret"     # the demo realm's users, inside the test container only


class Stack:
    def __init__(self, ports: dict, project: str, env: dict) -> None:
        self.ports, self.project, self.env = ports, project, env

    def url(self, name: str) -> str:
        return f"http://127.0.0.1:{self.ports[name]}"

    def service(self, name: str) -> str:
        return self.url("PY_PORT" if name == "orders-python" else "JAVA_PORT")

    @property
    def token_url(self) -> str:
        return f"{self.url('KC_PORT')}/realms/orders/protocol/openid-connect/token"

    def token(self, user: str) -> str:
        r = httpx.post(self.token_url, data={"grant_type": "password", "client_id": "orders-cli", "username": user,
                                             "password": PASSWORD}, timeout=10)
        r.raise_for_status()
        return r.json()["access_token"]

    def compose(self, *args: str, check: bool = True):
        return sh(["docker", "compose", "-f", str(LESSON / "compose/docker-compose.yml"), *args],
                  env=self.env, check=check, timeout=600)


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    need("docker")
    sh(["mvn", "-B", "-q", "-ntp", "-f", str(LESSON / "java/pom.xml"), "package", "-DskipTests", "-Djacoco.skip=true"],
       timeout=900)
    docker_build("secobs-capstone/orders-python:test", LESSON, dockerfile=LESSON / "Dockerfile.python")
    docker_build("secobs-capstone/orders-java:test", LESSON, dockerfile=LESSON / "Dockerfile.java")
    logs, rules = tmp_path_factory.mktemp("logs"), tmp_path_factory.mktemp("rules")
    logs.chmod(0o777)
    text = (LESSON / "prometheus/orders-slo-rules.yaml").read_text()
    for old, new in SHORTER.items():
        text = text.replace(old, new)
    (rules / "orders-slo-rules.yaml").write_text(text)
    rules.chmod(0o755)
    ports = {k: free_port() for k in ("KC_PORT", "PY_PORT", "JAVA_PORT", "PROM_PORT", "JAEGER_PORT", "LOKI_PORT")}
    project = f"capstone-{uuid.uuid4().hex[:6]}"
    env = {**{k: str(v) for k, v in ports.items()}, "COMPOSE_PROJECT_NAME": project, "LOG_DIR": str(logs),
           "RULES_DIR": str(rules), "ABUSE_LOCK_S": "60"}
    s = Stack(ports, project, env)
    s.compose("up", "-d")
    try:
        wait_http(f"{s.url('KC_PORT')}/realms/orders/.well-known/openid-configuration", timeout=240)
        for name in SERVICES:
            wait_http(f"{s.service(name)}/healthz", timeout=120)
        wait_http(f"{s.url('PROM_PORT')}/-/ready", timeout=60)
        wait_http(f"{s.url('LOKI_PORT')}/ready", timeout=120)
        wait_http(f"{s.url('JAEGER_PORT')}/api/v3/services", timeout=60)
        yield s
    finally:
        if os.environ.get("CI") or sys.exc_info()[0]:
            print(s.compose("logs", "--tail", "60", check=False).stdout[-15000:])
        s.compose("down", "-v", "--remove-orphans", check=False)


# --------------------------------------------------------------------------------- helpers
def poll(fn, timeout: float, what: str, interval: float = 1.0):
    deadline, last = time.monotonic() + timeout, None
    while time.monotonic() < deadline:
        try:
            last = fn()
            if last:
                return last
        except (httpx.HTTPError, KeyError, ValueError) as e:
            last = e
        time.sleep(interval)
    raise AssertionError(f"timed out after {timeout}s waiting for {what} (last: {last!r})")


def prom(stack, path: str, **params) -> dict:
    return httpx.get(f"{stack.url('PROM_PORT')}{path}", params=params, timeout=10).json()["data"]


def firing(stack, alert: str, job: str) -> bool:
    return any(a["labels"].get("alertname") == alert and a["labels"].get("job") == job and a["state"] == "firing"
               for a in prom(stack, "/api/v1/alerts")["alerts"])


def spans(otlp: dict) -> list[dict]:
    """Flatten Jaeger's api_v3 answer (OTLP JSON) into spans with a name, trace id, error flag and duration."""
    out = []
    for rs in (otlp.get("result") or {}).get("resourceSpans", []):
        for ss in rs.get("scopeSpans", []):
            for s in ss.get("spans", []):
                out.append({"trace_id": s["traceId"], "name": s["name"],
                            "error": (s.get("status") or {}).get("code") in (2, "STATUS_CODE_ERROR"),
                            "duration_ms": (int(s["endTimeUnixNano"]) - int(s["startTimeUnixNano"])) / 1e6})
    return out


def jaeger_spans(stack, service: str) -> list[dict]:
    """Every span of ``service`` in the last 15 minutes (Jaeger v2 serves only the api_v3 query API)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.%fZ")  # noqa: E731
    r = httpx.get(f"{stack.url('JAEGER_PORT')}/api/v3/traces", timeout=20, params={
        "query.service_name": service, "query.start_time_min": fmt(now - datetime.timedelta(minutes=15)),
        "query.start_time_max": fmt(now), "query.num_traces": "200"})
    return spans(r.json()) if r.status_code == 200 else []


def jaeger_trace(stack, trace_id: str) -> list[dict]:
    r = httpx.get(f"{stack.url('JAEGER_PORT')}/api/v3/traces/{trace_id}", timeout=10)
    return spans(r.json()) if r.status_code == 200 else []


def loki(stack, query: str) -> list:
    now = time.time_ns()
    r = httpx.get(f"{stack.url('LOKI_PORT')}/loki/api/v1/query_range",
                  params={"query": query, "start": now - 3600 * 10**9, "end": now, "limit": 5000}, timeout=10)
    r.raise_for_status()
    return r.json()["data"]["result"]


class Load:
    """A background client: GET /orders with a real Keycloak token, about 40 requests a second."""

    def __init__(self, base: str, token: str) -> None:
        self.base, self.token, self.stop = base, token, threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self) -> None:
        with httpx.Client(base_url=self.base, timeout=10, headers={"Authorization": f"Bearer {self.token}"}) as c:
            while not self.stop.is_set():
                c.get("/orders")
                time.sleep(0.025)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(15)


def faults(stack, service: str, error_rate: float = 0.0, latency_ms: int = 0) -> None:
    r = httpx.post(f"{stack.service(service)}/admin/faults", json={"error_rate": error_rate, "latency_ms": latency_ms},
                   headers={"Authorization": f"Bearer {stack.token('carol')}"}, timeout=10)
    assert r.status_code == 200, r.text


# ----------------------------------------------------------------------------------- tests
@pytest.mark.parametrize("service", SERVICES)
def test_keycloak_tokens_work_and_tampered_ones_do_not(stack, service):
    token = stack.token("alice")
    r = httpx.get(f"{stack.service(service)}/orders", headers={"Authorization": f"Bearer {token}"}, timeout=10)
    assert r.status_code == 200 and r.headers["x-content-type-options"] == "nosniff"
    head, body, sig = token.split(".")
    r = httpx.get(f"{stack.service(service)}/orders", headers={"Authorization": f"Bearer {head}.{body}.{sig[::-1]}"})
    assert r.status_code == 401


@pytest.mark.parametrize("service", SERVICES)
def test_injected_errors_fire_the_availability_alert_and_leave_error_traces(stack, service):
    other = next(s for s in SERVICES if s != service)
    with Load(stack.service(service), stack.token("alice")):
        time.sleep(5)
        faults(stack, service, error_rate=0.5)
        try:
            poll(lambda: firing(stack, "OrdersAvailabilityFastBurn", service), 120, f"availability alert for {service}")
            assert not firing(stack, "OrdersAvailabilityFastBurn", other)
            errors = poll(lambda: [s for s in jaeger_spans(stack, service) if s["error"]], 60, "error spans in Jaeger")
            assert any("/orders" in s["name"] for s in errors), {s["name"] for s in errors}
        finally:
            faults(stack, service)


@pytest.mark.parametrize("service", SERVICES)
def test_injected_latency_fires_the_latency_alert_and_exemplars_link_to_slow_traces(stack, service):
    with Load(stack.service(service), stack.token("alice")):
        faults(stack, service, latency_ms=400)
        try:
            poll(lambda: firing(stack, "OrdersLatencyFastBurn", service), 120, f"latency alert for {service}")
            now = time.time()
            ex = prom(stack, "/api/v1/query_exemplars",
                      query=f'orders_http_request_duration_seconds_bucket{{job="{service}"}}', start=now - 120, end=now)
            slow = [e["labels"]["trace_id"] for series in ex for e in series["exemplars"] if float(e["value"]) >= 0.4]
            assert slow, f"no exemplar of a slow request for {service}: {ex}"

            def slow_trace_in_jaeger():
                for trace_id in slow[-5:]:
                    found = jaeger_trace(stack, trace_id)
                    if found and max(s["duration_ms"] for s in found) >= 400:
                        return found
            trace = poll(slow_trace_in_jaeger, 60, "the exemplar's trace in Jaeger")
            assert any("fault.latency" in s["name"] for s in trace), [s["name"] for s in trace]
        finally:
            faults(stack, service)


@pytest.mark.parametrize("service", SERVICES)
def test_the_attack_script_is_blocked_everywhere(stack, service):
    proc = subprocess.run([sys.executable, "-m", "capstone_orders.attack", "--base-url", stack.service(service),
                           "--token-url", stack.token_url, "--brute-force", "12"],
                          cwd=LESSON / "python", capture_output=True, text=True, timeout=300)
    report = [json.loads(l) for l in proc.stdout.splitlines() if l.startswith('{"attack"')]
    assert len(report) == 19, proc.stdout + proc.stderr
    assert proc.returncode == 0, [r for r in report if not r["blocked"]]


@pytest.mark.parametrize("service", SERVICES)
def test_every_attack_is_a_security_event_in_loki_with_a_trace_and_no_pii(stack, service):
    wanted = {"auth.token_rejected", "authz.idor_attempt", "input.injection_attempt", "abuse.locked",
              "input.suspicious_content"}
    query = f'sum by (event) (count_over_time({{service_name="{service}"}} | json | security="true" [1h]))'

    def events():
        found = {r["metric"].get("event") for r in loki(stack, query)}
        return found if wanted <= found else None
    poll(events, 120, f"security events of {service} in Loki", interval=2)

    lines = [json.loads(v[1]) for stream in loki(stack, f'{{service_name="{service}"}}') for v in stream["values"]]
    raw = json.dumps(lines)
    assert "victim@example.com" not in raw and "eyJ" not in raw and PASSWORD not in raw
    idor = next(l for l in lines if l.get("event") == "authz.idor_attempt")
    assert len(idor["trace_id"]) == 32
    trace = poll(lambda: jaeger_trace(stack, idor["trace_id"]), 60, "the IDOR attempt's trace in Jaeger")
    assert {s["trace_id"] for s in trace} == {idor["trace_id"]}


def test_keycloak_locked_the_guessed_account_and_recorded_the_failures(stack):
    admin = httpx.post(f"{stack.url('KC_PORT')}/realms/master/protocol/openid-connect/token",
                       data={"grant_type": "password", "client_id": "admin-cli", "username": "admin",
                             "password": PASSWORD}, timeout=10).json()["access_token"]
    api = f"{stack.url('KC_PORT')}/admin/realms/orders"
    headers = {"Authorization": f"Bearer {admin}"}
    dave = httpx.get(f"{api}/users", params={"username": "dave", "exact": "true"}, headers=headers).json()[0]
    status = httpx.get(f"{api}/attack-detection/brute-force/users/{dave['id']}", headers=headers).json()
    assert status["disabled"] is True     # numFailures restarts once the account is locked, so count the events
    errors = httpx.get(f"{api}/events", params={"type": "LOGIN_ERROR", "user": dave["id"], "max": 100},
                       headers=headers).json()
    assert len(errors) >= 5 and {e["error"] for e in errors} & {"invalid_user_credentials", "user_temporarily_disabled"}
