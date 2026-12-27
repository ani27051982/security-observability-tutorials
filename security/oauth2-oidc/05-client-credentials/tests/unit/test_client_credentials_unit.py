"""Unit tests for lesson 05: caching, early refresh, no stampede, retry on 401, no retry on 403.

Author: Animesh Kumar Dubey
"""

import asyncio
import base64
import urllib.parse

import httpx
import pytest
from fastapi.testclient import TestClient

from oauth_client_credentials.service import ApiError, OrdersClient, create_app, from_env
from oauth_client_credentials.tokens import ClientCredentialsProvider, TokenError


class World:
    """A token endpoint and an orders API behind one MockTransport, and a clock the test moves."""

    def __init__(self, lifetime=300, token_status=200, api_status=None):
        self.now = 1000.0
        self.lifetime = lifetime
        self.token_status = token_status
        self.api_status = api_status or []  # statuses the API answers with, in order, then 200
        self.issued = 0
        self.token_forms = []
        self.auth_headers = []
        self.api_tokens = []

    def clock(self):
        return self.now

    async def handle(self, request: httpx.Request):
        if request.url.path == "/token":
            await asyncio.sleep(0.01)  # a real round trip: lets concurrent callers pile up
            self.token_forms.append(dict(urllib.parse.parse_qsl(request.content.decode())))
            self.auth_headers.append(request.headers.get("authorization"))
            if self.token_status != 200:
                return httpx.Response(self.token_status, json={"error": "invalid_client",
                                                               "error_description": "bad secret"})
            self.issued += 1
            return httpx.Response(200, json={"access_token": f"t{self.issued}", "expires_in": self.lifetime,
                                             "token_type": "Bearer", "scope": "orders.read"})
        self.api_tokens.append(request.headers["authorization"])
        status = self.api_status.pop(0) if self.api_status else 200
        if status == 401:
            return httpx.Response(401, headers={"www-authenticate": 'Bearer error="invalid_token"'})
        if status == 403:
            return httpx.Response(403, headers={"www-authenticate": 'Bearer error="insufficient_scope"'})
        if request.method == "POST":
            return httpx.Response(201, json={"id": 2})
        return httpx.Response(200, json={"orders": [{"id": 1}]})

    def http(self):
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handle), base_url="http://test")

    def provider(self, **kw):
        return ClientCredentialsProvider("http://idp/token", "reporting-job", "s3cret", kw.pop("scope", "orders.read"),
                                         http=self.http(), clock=self.clock, **kw)


def run(coro):
    return asyncio.run(coro)


def test_one_token_serves_many_calls_and_the_secret_travels_in_basic_auth():
    w = World()
    p = w.provider()

    async def many():
        return [await p.token() for _ in range(50)]

    assert set(run(many())) == {"t1"} and p.fetches == 1
    assert w.token_forms[0] == {"grant_type": "client_credentials", "scope": "orders.read"}
    assert w.auth_headers[0] == "Basic " + base64.b64encode(b"reporting-job:s3cret").decode()


def test_100_concurrent_callers_cause_one_token_request():
    w = World()
    p = w.provider()

    async def burst():
        return await asyncio.gather(*(p.token() for _ in range(100)))

    assert set(run(burst())) == {"t1"} and w.issued == 1


@pytest.mark.parametrize("lifetime, renew_after", [(300, 270), (3600, 3240), (60, 30)])
def test_renewal_happens_before_expiry(lifetime, renew_after):
    # margin = max(30 s, 10% of the lifetime): 300 s -> 30 s, 3600 s -> 360 s, 60 s -> 30 s
    w = World(lifetime=lifetime)
    p = w.provider()

    async def at(offset):
        w.now = 1000.0 + offset
        return await p.token()

    assert run(at(0)) == "t1"
    assert run(at(renew_after - 0.5)) == "t1"
    assert run(at(renew_after)) == "t2"


def test_token_errors_are_raised_with_the_oauth_error_code():
    w = World(token_status=401)
    with pytest.raises(TokenError) as e:
        run(w.provider().token())
    assert (e.value.status, e.value.error, str(e.value)) == (401, "invalid_client", "invalid_client: bad secret")


def test_a_non_json_error_is_reported_by_status():
    async def handle(request):
        return httpx.Response(502, text="bad gateway")

    p = ClientCredentialsProvider("http://idp/token", "c", "s", http=httpx.AsyncClient(transport=httpx.MockTransport(handle)))
    with pytest.raises(TokenError, match="http_502"):
        run(p.token())


def test_no_scope_asks_for_the_clients_defaults():
    w = World()
    run(w.provider(scope=None).token())
    assert w.token_forms[0] == {"grant_type": "client_credentials"}


def test_a_401_invalid_token_drops_the_token_and_retries_once():
    w = World(api_status=[401])
    p = w.provider()
    c = OrdersClient("http://api", p, w.http())
    assert run(c.orders()) == [{"id": 1}]
    assert w.api_tokens == ["Bearer t1", "Bearer t2"] and c.retries == 1


def test_a_second_401_and_a_403_are_not_retried():
    w = World(api_status=[401, 401])
    c = OrdersClient("http://api", w.provider(), w.http())
    with pytest.raises(ApiError) as e:
        run(c.orders())
    assert e.value.status == 401 and len(w.api_tokens) == 2
    w = World(api_status=[403])
    c = OrdersClient("http://api", w.provider(), w.http())
    with pytest.raises(ApiError, match="insufficient_scope"):
        run(c.create("x"))
    assert len(w.api_tokens) == 1 and w.issued == 1


def test_invalidate_ignores_a_token_that_is_no_longer_cached():
    w = World()
    p = w.provider()
    run(p.token())
    p.invalidate("old")
    assert p.cached.value == "t1"


def test_the_report_endpoint():
    w = World()
    app = create_app(w.provider(), "http://api", http=w.http())
    tc = TestClient(app)
    for _ in range(3):
        r = tc.get("/report")
    assert r.json() == {"orders": 1, "token_requests": 1, "retries": 0, "scope": "orders.read"}
    assert tc.get("/healthz").json() == {"status": "ok"}
    w.api_status = [403]
    assert tc.post("/report/annotate").json()["status"] == 403
    assert tc.post("/report/annotate").status_code == 200


def test_the_report_endpoint_when_things_fail():
    w = World(api_status=[403])
    tc = TestClient(create_app(w.provider(), "http://api", http=w.http()))
    assert tc.get("/report").json()["status"] == 403
    w = World(token_status=401)
    tc = TestClient(create_app(w.provider(), "http://api", http=w.http()))
    assert tc.get("/report").json()["error"] == "no token"


@pytest.mark.parametrize("method, path", [("GET", "/report"), ("POST", "/report/annotate")])
@pytest.mark.parametrize("down", ["token", "orders"])
def test_an_outage_is_a_502_not_a_500(method, path, down):
    w = World()

    async def handle(request):
        if ("token" in request.url.path) == (down == "token"):
            raise httpx.ConnectError("connection refused", request=request)
        return await w.handle(request)

    http = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    provider = ClientCredentialsProvider("http://idp/token", "reporting-job", "s3cret", http=http, clock=w.clock)
    tc = TestClient(create_app(provider, "http://api", http=http), raise_server_exceptions=False)
    r = tc.request(method, path)
    assert r.status_code == 502
    assert r.json()["error"] == ("no token" if down == "token" else "orders API unreachable")


@pytest.mark.parametrize("answer", [
    httpx.Response(200, headers={"content-type": "application/json"}, text="<html>maintenance</html>"),
    httpx.Response(200, text="<html>maintenance</html>"),
    httpx.Response(200, json={"error": "try later"}),
    httpx.Response(200, json=["t1"]),
])
def test_a_200_without_a_token_is_a_token_error(answer):
    w = World()
    http = httpx.AsyncClient(transport=httpx.MockTransport(lambda request: answer))
    p = ClientCredentialsProvider("http://idp/token", "reporting-job", "s3cret", http=http, clock=w.clock)
    with pytest.raises(TokenError, match="access_token"):
        run(p.token())


def test_an_error_page_with_status_200_from_the_orders_api_is_a_502():
    w = World()

    async def handle(request):
        return await w.handle(request) if "token" in request.url.path else httpx.Response(200, text="<html>")

    http = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    provider = ClientCredentialsProvider("http://idp/token", "reporting-job", "s3cret", http=http, clock=w.clock)
    tc = TestClient(create_app(provider, "http://api", http=http), raise_server_exceptions=False)
    for r in (tc.get("/report"), tc.post("/report/annotate")):
        assert (r.status_code, r.json()["detail"]) == (502, "no JSON answer")


def test_a_token_refused_by_the_api_during_a_failing_renewal_is_not_served():
    w = World()

    def handle(request):
        if p.fetches == 1:
            return httpx.Response(200, json={"access_token": "t1", "expires_in": 300})
        p.invalidate("t1")  # while the renewal is on its way, another request got a 401 with the old token
        return httpx.Response(503)

    http = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    p = ClientCredentialsProvider("http://idp/token", "reporting-job", "s3cret", http=http, clock=w.clock)
    assert run(p.token()) == "t1"
    w.now += 275
    with pytest.raises(TokenError, match="503"):
        run(p.token())


def test_while_the_idp_is_down_the_cached_token_serves_until_it_expires():
    w = World()
    p = w.provider()
    run(p.token())
    w.token_status = 503
    w.now += 275  # inside the margin: time to renew, but the token has 25 s left
    for _ in range(100):
        assert run(p.token()) == "t1"
    assert p.fetches == 2  # one failed try per 5 s, not one per request
    w.now += 5
    run(p.token())
    assert p.fetches == 3
    w.now += 20
    with pytest.raises(TokenError):
        run(p.token())


def test_from_env_defaults_to_the_reporting_job():
    app = from_env({})
    assert app.state.client.provider.client_id == "reporting-job" and app.state.client.provider.scope is None
