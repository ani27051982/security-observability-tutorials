"""Unit tests: the validator with generated keys, redaction, the guard, the store, and the whole
app in-process, attacked by the real attack script and faulted by the real fault injector.

Author: Animesh Kumar Dubey
"""

import json
import logging
import random
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from capstone_testkeys import AUDIENCE, ISSUER, Issuer
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from capstone_orders import attack, fault_injector, logs
from capstone_orders.app import SECURITY_HEADERS, create_app
from capstone_orders.auth import AuthError, JwksCache, TokenValidator, http_jwks
from capstone_orders.guard import AbuseGuard, injection_signatures
from capstone_orders.redact import EMAIL, JWT, luhn_ok, redact, redact_text
from capstone_orders.settings import Settings
from capstone_orders.store import OrderStore
from capstone_orders.telemetry import route_of, tracer_provider


# ----------------------------------------------------------------------------------- fixtures
@pytest.fixture(scope="module")
def issuer():
    return Issuer()


def validator_for(issuer, refresh_s=30.0):
    return TokenValidator(JwksCache(issuer.jwks, refresh_s), ISSUER, AUDIENCE)


class Collect(logging.Handler):
    def __init__(self, service):
        super().__init__()
        self.lines = []
        self.setFormatter(logs.JsonFormatter(service))

    def emit(self, record):
        self.lines.append(json.loads(self.format(record)))


@pytest.fixture()
def stack(issuer):
    exporter = InMemorySpanExporter()
    provider = tracer_provider("orders-python")
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    settings = Settings(issuer=ISSUER, audience=AUDIENCE, faults_enabled=True, abuse_max_failures=10,
                        abuse_window_s=60, abuse_lock_s=60)
    app = create_app(settings, validator_for(issuer), provider)
    collect = Collect("orders-python")
    logging.getLogger().addHandler(collect)
    client = TestClient(app)
    yield client, exporter, collect.lines
    logging.getLogger().removeHandler(collect)
    client.close()


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def events(lines):
    return [l["event"] for l in lines if l.get("security")]


# ---------------------------------------------------------------------------------- validator
def test_a_valid_token_gives_the_principal(issuer):
    p = validator_for(issuer).validate(issuer.token("carol", roles=["orders-admin"]))
    assert p.subject == issuer.subject("carol") and p.username == "carol"
    assert p.scopes == {"openid", "orders:read", "orders:write"} and p.roles == {"orders-admin"}


@pytest.mark.parametrize("forge, reason", [
    (lambda i: "not-a-jwt", "malformed"),
    (lambda i: attack.alg_none(i.token()), "alg_not_allowed"),
    (lambda i: attack.hs256_with_public_key(i.token(), i.public_pem), "alg_not_allowed"),
    (lambda i: attack.own_key(i.token()), "unknown_kid"),
    (lambda i: attack.own_key(i.token(), kid=i.kid), "bad_signature"),
    (lambda i: attack.swapped_claims(i.token(), sub="someone-else"), "bad_signature"),
    (lambda i: i.token(lifetime=-120), "expired"),
    (lambda i: i.token(iss="http://evil.test/realms/orders"), "wrong_issuer"),
    (lambda i: i.token(aud="another-api"), "wrong_audience"),
    (lambda i: i.token(nbf=int(time.time()) + 3600), "not_yet_valid"),
    (lambda i: i.token(sub=None), "invalid"),
])
def test_every_tampered_or_wrong_token_is_rejected_with_its_reason(issuer, forge, reason):
    with pytest.raises(AuthError) as e:
        validator_for(issuer).validate(forge(issuer))
    assert e.value.reason == reason


def test_expiry_has_thirty_seconds_of_leeway(issuer):
    assert validator_for(issuer).validate(issuer.token(lifetime=-20)).username == "alice"


def test_jwks_is_refetched_for_a_new_kid_but_not_more_often_than_allowed(issuer):
    calls = []
    rotated = Issuer(kid="test-key-2")
    current = {"jwks": issuer.jwks()}

    def fetch():
        calls.append(1)
        return current["jwks"]

    v = TokenValidator(JwksCache(fetch, min_refresh_s=0.0), ISSUER, AUDIENCE)
    v.validate(issuer.token())
    current["jwks"] = rotated.jwks()                      # the issuer rotated its key
    assert v.validate(rotated.token()).username == "alice"
    assert len(calls) == 2
    slow = TokenValidator(JwksCache(fetch, min_refresh_s=3600), ISSUER, AUDIENCE)
    for _ in range(5):
        with pytest.raises(AuthError):
            slow.validate(attack.own_key(issuer.token()))   # unknown kids cannot force a fetch storm
    assert len(calls) == 3


def test_an_unreachable_jwks_is_an_auth_failure_not_a_crash():
    def down():
        raise httpx.ConnectError("down")
    with pytest.raises(AuthError) as e:
        TokenValidator(JwksCache(down), ISSUER, AUDIENCE).validate(Issuer().token())
    assert e.value.reason == "jwks_unavailable"


def test_an_issuer_that_does_not_answer_is_asked_once_a_second_at_most(issuer):
    calls = []

    def down():
        calls.append(1)
        raise httpx.ConnectError("down")
    v = TokenValidator(JwksCache(down), ISSUER, AUDIENCE)
    for _ in range(5):
        with pytest.raises(AuthError) as e:
            v.validate(issuer.token())
        assert e.value.reason == "jwks_unavailable"
    assert len(calls) == 1


@pytest.mark.parametrize("answer", [[], {"keys": ["k"]}, {"keys": [{"kty": "RSA", "kid": "k", "n": "?"}]}])
def test_an_answer_that_is_not_a_key_set_counts_as_no_answer(issuer, answer):
    calls = []
    v = TokenValidator(JwksCache(lambda: calls.append(1) or answer), ISSUER, AUDIENCE)
    for _ in range(3):
        with pytest.raises(AuthError) as e:
            v.validate(issuer.token())
        assert e.value.reason == "jwks_unavailable"
    assert len(calls) == 1


def test_a_known_key_does_not_wait_for_an_issuer_that_is_slow(issuer):
    asked, answer = threading.Event(), threading.Event()

    def fetch():
        if cache.keys:
            asked.set()
            answer.wait(30)
        return issuer.jwks()
    cache = JwksCache(fetch, min_refresh_s=0)
    assert cache.get("test-key-1") is not None
    with ThreadPoolExecutor(2) as pool:
        unknown = pool.submit(cache.get, "somebody-else")
        try:
            assert asked.wait(30)
            assert pool.submit(cache.get, "test-key-1").result(timeout=10) is not None
            assert not unknown.done()
        finally:
            answer.set()
        assert unknown.result(timeout=30) is None


def test_http_jwks_fetches_with_httpx(issuer, monkeypatch):
    monkeypatch.setattr(httpx, "get", lambda url, timeout: httpx.Response(200, json=issuer.jwks(),
                                                                          request=httpx.Request("GET", url)))
    assert http_jwks("http://issuer.test/certs")()["keys"][0]["kid"] == issuer.kid


# ---------------------------------------------------------------------------------- redaction
def test_redaction_by_key_and_by_pattern():
    assert redact({"password": "hunter2", "Authorization": "Bearer abc", "nested": {"api_key": "k"}}) == {
        "password": "[REDACTED]", "Authorization": "[REDACTED]", "nested": {"api_key": "[REDACTED]"}}
    assert redact_text("mail bob@example.com now") == "mail [EMAIL] now"
    assert redact_text("card 4111 1111 1111 1111 ok") == "card [CARD] ok"
    assert redact_text("order 4111111111111112") == "order 4111111111111112"     # fails Luhn: not a card
    assert redact_text("Bearer abc.def") == "Bearer [REDACTED]"
    assert redact(["eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", 7]) == ["[JWT]", 7]
    assert luhn_ok("79927398713") and not luhn_ok("79927398710")


def test_a_value_glued_to_other_text_is_redacted_too():
    assert redact_text("export bob@example.com_2026.csv") == "export [EMAIL]_2026.csv"
    assert redact_text("bob@example.com1") == "[EMAIL]1"
    assert redact_text("session_eyJhbGciOiJI.eyJzdWIiOiJ1.c2ln") == "session_[JWT]"
    assert redact_text("a@b.com.x@c.com") == "[EMAIL][EMAIL]"
    for ordinary in ("user@host", "lodash@4.17.21", "image@sha256:4bf92f35", "KeyJournal.append.now", "a.b.c @ 10:30"):
        assert redact_text(ordinary) == ordinary


@pytest.mark.parametrize("text,expected", [
    ("jos\u00e9@example.com", "[EMAIL]"), ("bob@ex\u00e4mple.de", "[EMAIL]"), ("jose\u0301@example.com", "[EMAIL]"),
    ("GET /search?email=bob.b%40example.com&page=2", "GET /search?email=[EMAIL]&page=2"),  # how clients send an @
    ("?to=a%40b.com%2Cbob%40c.com", "?to=[EMAIL][EMAIL]"),
    ("4111 1111 1111 1111 12/27", "[CARD] 12/27"),  # card and expiry: together 18 digits that fail Luhn
    ("4111111111111111 3 times", "[CARD] 3 times"), ("2026-12-27-4111-1111-1111-1111-9", "2026-12-27-[CARD]-9"),
    ("3782 822463 10005 0", "[CARD] 0"), ("4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1", "[CARD]"),
    ("4111111111111112 12/27", "4111111111111112 12/27"),
    ("\u5361\u53f74111111111111111", "\u5361\u53f7[CARD]"), ("\u53f7Bearer abc", "\u53f7Bearer [REDACTED]"),  # no space between words
])
def test_other_ways_to_write_a_value_are_redacted_too(text, expected):
    assert redact_text(text) == expected


@pytest.mark.parametrize("piece", ["a.", "a@a.", "a%40a.", "eyJaaaaa-", "eyJaaaaa.", "bearer "])
def test_crafted_text_costs_about_as_much_as_ordinary_text(piece):
    """The formatter runs inside the request, on text the caller chose: no pattern may start again at every piece."""
    def text(unit):
        return (unit * (32_000 // len(unit) + 1))[:32_000]

    best = {}
    for _ in range(3):
        for kind, value in (("crafted", text(piece)), ("ordinary", text("order o-17 for bob@example.com, "))):
            start = time.perf_counter()
            redact_text(value)
            best[kind] = min(best.get(kind, 1e9), time.perf_counter() - start)
    assert best["crafted"] < 15 * best["ordinary"], best


@pytest.mark.parametrize("piece", ["1 1-", "1234 "])
def test_the_cost_of_the_card_rule_grows_with_the_length_and_not_with_its_square(piece):
    """It tries each group of digits with the four after it, which costs more than reading past ordinary words: compare it
    with itself. 32 times the text takes about 33 times as long; a rule that tried every later group would take 1,000."""
    def cost(length):
        text, best = (piece * length)[:length], float("inf")
        for _ in range(5):
            start = time.perf_counter()
            redact_text(text)
            best = min(best, time.perf_counter() - start)
        return best

    assert cost(32_000) < 320 * cost(1_000)


def test_the_patterns_redact_exactly_what_the_slow_and_obvious_ones_do():
    """The reference costs the square of the length, because it starts again at every character."""
    slow_jwt = re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
    local, domain = r"[A-Za-z0-9._%+\u0080-\U0010ffff-]", r"[A-Za-z0-9.\u0080-\U0010ffff-]+\.[A-Za-z\u0080-\U0010ffff]{2,}"
    slow_email = re.compile(f"{local}+@{domain}|{local}*?%40{domain}")
    pieces = ["a", "Z", "7", ".", "-", "_", "+", "%40", "@", "@", ":", " ", "\u00e9", "jane.doe", "example.com", ".com", "a@b.co",
              "eyJ", "eyJabcde", ".abcde", ".eyJabcde", ".sig"]
    rng, found = random.Random(20261227), {"jwt": 0, "email": 0}
    for _ in range(20_000):
        text = "".join(rng.choices(pieces, k=rng.randint(2, 12)))
        for name, slow, fast in (("jwt", slow_jwt, JWT), ("email", slow_email, EMAIL)):
            expected = [m.span() for m in slow.finditer(text)]
            found[name] += bool(expected)
            assert [m.span("secret") for m in fast.finditer(text) if m["secret"]] == expected, (name, text)
    assert min(found.values()) > 100, found


# ----------------------------------------------------------------------- guard and signatures
def test_guard_locks_after_n_failures_in_the_window_and_unlocks_later():
    now = [0.0]
    g = AbuseGuard(3, window_s=10, lock_s=30, clock=lambda: now[0])
    assert [g.fail("ip:a") for _ in range(2)] == [False, False]
    now[0] = 11                                             # the first two left the window
    assert g.fail("ip:a") is False and not g.locked("ip:a")
    assert g.fail("ip:a") is False and g.fail("ip:a") is True and g.locked("ip:a")
    assert not g.locked("ip:b")
    now[0] = 42
    assert not g.locked("ip:a")


def test_injection_signatures():
    assert injection_signatures("A1' OR '1'='1") == ["sql"]
    assert injection_signatures("<script>x</script>", "${jndi:ldap://x}") == ["jndi", "xss"]
    assert injection_signatures("ok\nforged", "../../etc/passwd", 42) == ["log_forging", "path_traversal"]
    assert injection_signatures("WIDGET-42", "a normal note") == []


def test_store_uses_placeholders_so_injection_is_just_data():
    s = OrderStore()
    o = s.create("alice", "A1' OR '1'='1", 1, "'; DROP TABLE orders; --", None)
    assert s.get(o["id"])["note"] == "'; DROP TABLE orders; --"
    assert s.by_owner("alice' OR '1'='1", "open") == [] and len(s.by_owner("alice", "open")) == 1
    assert s.get(999) is None


def test_the_algorithm_confusion_attack_uses_the_signing_key(issuer):
    other = Issuer(kid="enc-key").jwks()["keys"][0]          # Keycloak also publishes an encryption key
    jwks = {"keys": [{**other, "use": "enc", "alg": "RSA-OAEP"}, *issuer.jwks()["keys"]]}
    assert attack.public_pem_from_jwks(jwks) == issuer.public_pem


def test_route_labels_are_bounded():
    assert [route_of(p) for p in ("/orders", "/orders/7", "/orders/x%20OR", "/admin/faults", "/wp-login.php")] == [
        "/orders", "/orders/{id}", "/orders/{id}", "/admin/faults", "other"]


# ------------------------------------------------------------------------- the app: happy path
def test_owner_creates_reads_and_lists_and_every_answer_has_security_headers(stack, issuer):
    client, exporter, lines = stack
    alice = bearer(issuer.token("alice"))
    created = client.post("/orders", json={"sku": "WIDGET-1", "quantity": 2, "ship_to_email": "alice@example.com"},
                          headers=alice)
    assert created.status_code == 201
    order = created.json()
    assert client.get(f"/orders/{order['id']}", headers=alice).json() == order
    assert client.get("/orders?status=open", headers=alice).json() == {"orders": [order]}
    for r in (created, client.get("/orders"), client.get("/nope"), client.get("/healthz")):
        for name, value in SECURITY_HEADERS.items():
            assert r.headers[name] == value
    assert "server" not in client.get("/healthz").headers


def test_logs_are_json_with_trace_ids_and_no_pii(stack, issuer):
    client, exporter, lines = stack
    token = issuer.token("alice")
    client.post("/orders", json={"sku": "WIDGET-2", "quantity": 1, "ship_to_email": "alice@example.com"},
                headers=bearer(token))
    created = next(l for l in lines if l["message"] == "order created")
    assert created["ship_to_email"] == "[EMAIL]" and created["sku"] == "WIDGET-2"
    request_line = next(l for l in lines if l["message"] == "request" and l["route"] == "/orders")
    server_span = next(s for s in exporter.get_finished_spans() if s.name == "POST /orders")
    assert request_line["trace_id"] == format(server_span.context.trace_id, "032x")
    raw = json.dumps(lines)
    assert "alice@example.com" not in raw and token not in raw


def test_spans_carry_no_pii_from_the_path_or_an_exception(stack, issuer, monkeypatch):
    client, exporter, _ = stack
    client.get("/orders/bob@example.com", headers=bearer(issuer.token()))

    def broken(*_args):
        raise ValueError("cannot read the row of bob@example.com")
    monkeypatch.setattr(OrderStore, "by_owner", broken)
    assert client.get("/orders", headers=bearer(issuer.token())).status_code == 500
    text = "\n".join(s.to_json() for s in exporter.get_finished_spans())
    assert "bob@example.com" not in text
    assert "/orders/[EMAIL]" in text and "cannot read the row of [EMAIL]" in text


def test_incoming_trace_context_is_continued(stack, issuer):
    client, exporter, _ = stack
    parent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
    client.get("/orders", headers={**bearer(issuer.token()), "traceparent": parent})
    span = next(s for s in exporter.get_finished_spans() if s.name == "GET /orders")
    assert format(span.context.trace_id, "032x") == "0af7651916cd43dd8448eb211c80319c"
    assert span.attributes["enduser.id"] == issuer.subject("alice")
    assert {s.name for s in exporter.get_finished_spans()} >= {"GET /orders", "db.select"}


def test_an_unreachable_issuer_is_our_error_and_not_a_mark_against_the_client(issuer):
    def down():
        raise httpx.ConnectError("down")
    app = create_app(Settings(issuer=ISSUER, audience=AUDIENCE), TokenValidator(JwksCache(down), ISSUER, AUDIENCE))
    client = TestClient(app)
    assert {client.get("/orders", headers=bearer(issuer.token())).status_code for _ in range(12)} == {503}
    metrics = client.get("/metrics").text
    assert 'orders_http_requests_total{method="GET",route="/orders",status="503"} 12.0' in metrics
    assert 'orders_security_events_total{event="auth.token_rejected"} 0.0' in metrics


def test_metrics_have_red_series_and_exemplars_in_openmetrics(stack, issuer):
    client, _, _ = stack
    # Exported at 0: rate() of a series that is born at 12 is 0, and a first burst would not count.
    assert 'orders_security_events_total{event="abuse.locked"} 0.0' in client.get("/metrics").text
    client.get("/orders", headers=bearer(issuer.token()))
    client.get("/orders")
    text = client.get("/metrics").text
    assert 'orders_http_requests_total{method="GET",route="/orders",status="200"} 1.0' in text
    assert 'orders_http_requests_total{method="GET",route="/orders",status="401"} 1.0' in text
    assert 'orders_security_events_total{event="auth.token_rejected"} 1.0' in text
    om = client.get("/metrics", headers={"Accept": "application/openmetrics-text; version=1.0.0"})
    assert om.headers["content-type"].startswith("application/openmetrics-text")
    assert '# {trace_id="' in om.text and om.text.rstrip().endswith("# EOF")


# ----------------------------------------------------------- the app: attacks from attack.py
def test_token_tampering_is_blocked_and_each_attempt_is_a_security_event(stack, issuer):
    client, exporter, lines = stack
    results = attack.token_tampering(client, issuer.token(), issuer.public_pem, issuer.kid)
    assert all(o.blocked for o in results), results
    reasons = [l["reason"] for l in lines if l.get("event") == "auth.token_rejected"]
    assert reasons == ["alg_not_allowed", "alg_not_allowed", "bad_signature", "unknown_kid", "bad_signature",
                       "malformed", "missing"]
    span_events = {e.name for s in exporter.get_finished_spans() for e in s.events}
    assert "security.auth.token_rejected" in span_events


def test_idor_and_mass_assignment_are_blocked(stack, issuer):
    client, _, lines = stack
    results = attack.idor(client, issuer.token("alice"), issuer.token("bob"))
    assert all(o.blocked for o in results), results
    idor_event = next(l for l in lines if l.get("event") == "authz.idor_attempt")
    assert idor_event["subject"] == issuer.subject("bob")
    admin = bearer(issuer.token("carol", roles=["orders-admin"]))
    assert client.get("/orders/1", headers=admin).status_code == 200      # admins may read any order


def test_injections_are_rejected_and_flagged(stack, issuer):
    client, _, lines = stack
    results = attack.injection(client, issuer.token())
    assert all(o.blocked for o in results), results
    flagged = [l for l in lines if l.get("event") == "input.injection_attempt"]
    assert len(flagged) == 6
    assert {s for l in flagged for s in l["signatures"]} >= {"sql", "jndi", "log_forging"}
    assert any(l.get("event") == "input.suspicious_content" for l in lines)
    assert not any("admin logged in" in l["message"] for l in lines)   # the forged line never became a line


def test_a_plain_typo_is_not_a_security_event(stack, issuer):
    client, _, lines = stack
    r = client.post("/orders", json={"sku": "widget", "quantity": 0}, headers=bearer(issuer.token()))
    assert r.status_code == 422 and r.json()["fields"] == ["quantity", "sku"]
    assert events(lines) == []


def test_brute_force_locks_out_the_client_and_the_user(stack, issuer):
    client, _, lines = stack
    assert attack.id_enumeration(client, issuer.token("alice"), issuer.token("bob"), 12).blocked
    assert client.get("/orders", headers=bearer(issuer.token("bob"))).status_code == 429
    assert attack.token_guessing(client, 12).blocked
    assert client.get("/orders", headers=bearer(issuer.token("alice"))).status_code == 429   # the IP is locked
    assert {"abuse.locked", "abuse.rate_limited"} <= set(events(lines))


def test_insufficient_scope_is_forbidden(stack, issuer):
    client, _, lines = stack
    r = client.post("/orders", json={"sku": "WIDGET-3", "quantity": 1}, headers=bearer(issuer.token(scope="orders:read")))
    assert r.status_code == 403 and "insufficient_scope" in r.headers["www-authenticate"]
    assert "authz.insufficient_scope" in events(lines)


def test_password_guessing_ends_with_the_real_password_refused(monkeypatch):
    def handler(request):
        return httpx.Response(401, json={"error": "invalid_grant"})
    real = httpx.Client
    monkeypatch.setattr(attack.httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler)))
    assert attack.password_guessing("http://idp.test/token", "cli", "dave", "pw", 3).blocked


# --------------------------------------------------------------------- the app: fault injector
def test_faults_need_the_flag_and_the_role(issuer):
    off = TestClient(create_app(Settings(issuer=ISSUER, audience=AUDIENCE), validator_for(issuer)))
    chaos = bearer(issuer.token("carol", roles=["chaos-engineer"]))
    assert off.post("/admin/faults", json={"error_rate": 1}, headers=chaos).status_code == 404


def test_injected_errors_and_latency_show_in_answers_spans_and_metrics(stack, issuer):
    client, exporter, lines = stack
    assert client.post("/admin/faults", json={"error_rate": 1}, headers=bearer(issuer.token())).status_code == 403
    chaos = issuer.token("carol", roles=["chaos-engineer"])
    assert fault_injector.set_faults(client, chaos, error_rate=0.5, latency_ms=30) == {"error_rate": 0.5, "latency_ms": 30}
    summary = fault_injector.load(client, issuer.token("alice"), seconds=0.6, concurrency=1)
    assert summary["statuses"]["503"] in (summary["requests"] // 2, (summary["requests"] + 1) // 2)
    assert summary["p50_ms"] >= 30
    spans = exporter.get_finished_spans()
    failed = [s for s in spans if s.name == "GET /orders" and s.attributes["http.response.status_code"] == 503]
    assert failed and all(s.status.status_code.name == "ERROR" for s in failed)
    assert any(e.name == "fault.injected" for s in failed for e in s.events)
    assert any(s.name == "fault.latency" for s in spans)
    assert 'status="503"' in client.get("/metrics").text
    assert any(l.get("event") == "faults.changed" for l in lines)
    assert fault_injector.set_faults(client, chaos) == {"error_rate": 0.0, "latency_ms": 0}


def test_an_unexpected_error_is_a_generic_500_with_a_trace_id(stack, issuer, monkeypatch):
    client, exporter, lines = stack
    import capstone_orders.store as store_mod
    monkeypatch.setattr(store_mod.OrderStore, "by_owner", lambda *a: 1 / 0)
    r = client.get("/orders", headers=bearer(issuer.token()))
    assert r.status_code == 500 and r.json()["error"] == "internal error" and len(r.json()["trace_id"]) == 32
    assert "ZeroDivisionError" not in r.text
    assert any(l.get("error_type") == "ZeroDivisionError" for l in lines)


# ------------------------------------------------------------------------- the CLIs end to end
def test_attack_cli_reports_every_attack_blocked(issuer, monkeypatch, capsys):
    app = create_app(Settings(issuer=ISSUER, audience=AUDIENCE), validator_for(issuer))
    monkeypatch.setattr(attack, "password_token", lambda url, cid, user, pw: issuer.token(user))
    monkeypatch.setattr(attack.httpx, "get", lambda url, timeout: httpx.Response(200, json=issuer.jwks(),
                                                                                request=httpx.Request("GET", url)))
    monkeypatch.setattr(attack.httpx, "Client", lambda base_url, timeout: TestClient(app, base_url=base_url))
    assert attack.main(["--base-url", "http://testserver", "--token-url", "http://idp.test/token",
                        "--brute-force", "0"]) == 0
    lines = [json.loads(l) for l in capsys.readouterr().out.splitlines()]
    report = [l for l in lines if "attack" in l]          # the app's own JSON logs go to stdout too
    assert len(report) == 16 and all(l["blocked"] for l in report)


def test_fault_injector_cli(issuer, monkeypatch, capsys):
    app = create_app(Settings(issuer=ISSUER, audience=AUDIENCE, faults_enabled=True), validator_for(issuer))
    monkeypatch.setattr(fault_injector, "password_token",
                        lambda url, cid, user, pw: issuer.token(user, roles=["chaos-engineer"] if user == "carol" else []))
    monkeypatch.setattr(fault_injector.httpx, "Client", lambda base_url, timeout: TestClient(app, base_url=base_url))
    assert fault_injector.main(["--base-url", "http://testserver", "--token-url", "http://idp.test/token",
                                "--error-rate", "1", "--seconds", "0.2", "--concurrency", "1", "--reset"]) == 0
    out = [l for l in map(json.loads, capsys.readouterr().out.splitlines()) if "service" not in l]
    assert out[0]["faults"]["error_rate"] == 1 and set(out[1]["statuses"]) == {"503"}
    assert out[2]["faults"]["error_rate"] == 0


def test_password_token_uses_the_password_grant(monkeypatch):
    seen = {}

    def post(url, data, timeout):
        seen.update(data)
        return httpx.Response(200, json={"access_token": "t"}, request=httpx.Request("POST", url))
    monkeypatch.setattr(attack.httpx, "post", post)
    assert attack.password_token("http://idp.test/token", "orders-cli", "alice", "pw") == "t"
    assert seen["grant_type"] == "password"


def test_settings_from_env_and_the_lazy_module_app(monkeypatch):
    monkeypatch.setenv("FAULTS_ENABLED", "true")
    monkeypatch.setenv("ABUSE_LOCK_S", "5")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector.test:4318")
    s = Settings.from_env()
    assert s.faults_enabled and s.abuse_lock_s == 5.0 and s.otlp_endpoint.endswith(":4318")
    import capstone_orders.app as module
    assert module.app.title == "orders (capstone)"
    with pytest.raises(AttributeError):
        module.nothing_here  # noqa: B018


def test_logs_also_go_to_a_file_for_the_collector(tmp_path):
    log_file = tmp_path / "orders.log"
    logs.setup("orders-python", str(log_file))
    logs.security_event("auth.token_rejected", reason="expired", note="mail me at eve@example.com")
    line = json.loads(log_file.read_text().splitlines()[-1])
    assert line["event"] == "auth.token_rejected" and line["note"] == "mail me at [EMAIL]" and line["level"] == "WARNING"
    logs.setup("orders-python")
