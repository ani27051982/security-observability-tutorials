"""Unit: metadata theft, blocklist bypasses, redirects and DNS rebinding against the three fetchers.

Author: Animesh Kumar Dubey

Two local servers stand in for the network: a fake metadata service on 127.0.0.1 and a "public"
CDN on 127.0.0.2 (declared public for the lab). No traffic leaves the machine.
"""

import gzip
import ipaddress
import time
import tracemalloc
from dataclasses import replace

import httpx
import pytest
from fastapi.testclient import TestClient

from api_ssrf.api import create_app, policy_from_env
from api_ssrf.fetchers import fetch_naive, fetch_vulnerable
from api_ssrf.guard import Blocked, Policy, address_problem, check_then_fetch, fetch_fixed, lab_resolver, validate
from apisec_lab_support.servers import CREDENTIALS_PATH, cdn_routes, drip_reply, metadata_routes, redirect_to, serve


@pytest.fixture(scope="module")
def lab():
    with serve("127.0.0.1", metadata_routes()) as meta, serve("127.0.0.2", cdn_routes()) as cdn:
        meta_url = f"http://127.0.0.1:{meta[1]}{CREDENTIALS_PATH}"
        cdn[2]["/redirect"] = redirect_to(meta_url)
        cdn[2]["/hop"] = redirect_to("/logo.txt")
        cdn[2]["/drip"] = drip_reply
        cdn[2]["/loop"] = redirect_to("/loop")
        policy = Policy(frozenset({"cdn.lab.test"}), allowed_ports=frozenset({80, 443, cdn[1]}),
                        lab_public_nets=(ipaddress.ip_network("127.0.0.2/32"),))
        resolver = lab_resolver({"cdn.lab.test": "127.0.0.2", "meta.lab.test": "127.0.0.1"})
        yield {"meta_port": meta[1], "cdn_port": cdn[1], "meta_url": meta_url, "policy": policy, "resolver": resolver,
               "cdn": f"http://cdn.lab.test:{cdn[1]}"}


def test_vulnerable_fetches_the_metadata_credentials(lab):
    body = fetch_vulnerable(lab["meta_url"]).body
    assert b"LAB-FAKE-ACCESS-KEY" in body


@pytest.mark.parametrize("spelling", ["127.0.0.1", "localhost"])
def test_naive_blocks_the_obvious_spellings(lab, spelling):
    with pytest.raises(Blocked):
        fetch_naive(lab["meta_url"].replace("127.0.0.1", spelling))


@pytest.mark.parametrize("spelling", ["2130706433", "0x7f000001", "127.1"])
def test_naive_blocklist_bypasses(lab, spelling):
    url = lab["meta_url"].replace("127.0.0.1", spelling)
    assert b"LAB-FAKE-ACCESS-KEY" in fetch_naive(url).body
    with pytest.raises(Blocked, match="allow-list"):
        validate(url, lab["policy"], lab["resolver"])


def test_naive_is_bypassed_by_a_redirect_from_an_allowed_looking_host(lab):
    url = f"http://127.0.0.2:{lab['cdn_port']}/redirect"
    result = fetch_naive(url)
    assert b"LAB-FAKE-ACCESS-KEY" in result.body and len(result.hops) == 2


def test_fixed_fetches_the_allowed_host_through_the_pinned_ip(lab):
    result = fetch_fixed(f"{lab['cdn']}/logo.txt", lab["policy"], lab["resolver"])
    assert (result.status, result.body, result.hops) == (200, b"public logo bytes", ["cdn.lab.test -> 127.0.0.2"])
    hop = fetch_fixed(f"{lab['cdn']}/hop", lab["policy"], lab["resolver"])
    assert hop.body == b"public logo bytes" and len(hop.hops) == 2


def test_fixed_revalidates_every_redirect_hop(lab):
    with pytest.raises(Blocked, match="'127.0.0.1' not on the allow-list"):
        fetch_fixed(f"{lab['cdn']}/redirect", lab["policy"], lab["resolver"])
    with pytest.raises(Blocked, match="redirects"):
        fetch_fixed(f"{lab['cdn']}/loop", lab["policy"], lab["resolver"])


def test_fixed_caps_the_response_size(lab):
    with pytest.raises(Blocked, match="larger than"):
        fetch_fixed(f"{lab['cdn']}/big", lab["policy"], lab["resolver"])


@pytest.mark.parametrize("url,reason", [
    ("file:///etc/passwd", "scheme"),
    ("gopher://cdn.lab.test/", "scheme"),
    ("http://cdn.lab.test@169.254.169.254/", "user info"),
    ("http://169.254.169.254/latest/meta-data/", "allow-list"),
    ("http://cdn.lab.test:22/", "port 22"),
    ("http://cdn.lab.test:99999/", "bad port"),
    ("http://evil.test/", "allow-list"),
])
def test_validation_rules(lab, url, reason):
    with pytest.raises(Blocked, match=reason):
        validate(url, lab["policy"], lab["resolver"])


def test_trailing_dot_and_case_do_not_bypass_the_allow_list(lab):
    t = validate(f"HTTP://CDN.LAB.TEST.:{lab['cdn_port']}/x?y=1", lab["policy"], lab["resolver"])
    assert (t.host, t.path, t.ip) == ("cdn.lab.test", "/x?y=1", "127.0.0.2")


@pytest.mark.parametrize("answers,reason", [
    (["127.0.0.1"], "loopback"),
    (["169.254.169.254"], "link-local"),
    (["10.0.0.5"], "private"),
    (["100.64.0.1"], "not globally routable"),
    (["::ffff:127.0.0.1"], "loopback"),
    (["fd00::1"], "private"),
    # IPv6 spellings that carry 127.0.0.1 inside: NAT64 (two prefixes), 6to4, Teredo, IPv4-compatible
    (["64:ff9b::7f00:1"], "reserved"), (["64:ff9b:1::7f00:1"], "private"), (["2002:7f00:1::"], "private"),
    (["2001::7f00:1"], "private"), (["::7f00:1"], "reserved"),
    (["192.88.99.2"], "not globally routable"),   # the retired 6to4 relay range
    (["fec0::1"], "site-local"),                  # deprecated (RFC 3879), but still not the internet
    (["93.184.215.14", "10.0.0.5"], "private"),   # one bad record in a round-robin answer is enough
    ([], "no address"),
])
def test_an_allowed_name_that_resolves_inside_is_refused(answers, reason):
    policy = Policy(frozenset({"cdn.example.com"}))
    with pytest.raises(Blocked, match=reason):
        validate("http://cdn.example.com/", policy, lambda host: answers)


def test_unresolvable_names_are_refused():
    def broken(host):
        raise OSError("NXDOMAIN")

    with pytest.raises(Blocked, match="cannot resolve"):
        validate("http://cdn.example.com/", Policy(frozenset({"cdn.example.com"})), broken)


def test_public_addresses_pass():
    assert address_problem("93.184.215.14") is None
    assert address_problem("2606:4700::6810:84e5") is None


def test_dns_rebinding_beats_check_then_fetch_but_not_pinning():
    answers = iter([["93.184.215.14"], ["127.0.0.1"], ["93.184.215.14"], ["127.0.0.1"]])
    resolver = lambda host: next(answers)  # noqa: E731  a TTL-0 attacker DNS: public, then loopback
    seen = []
    transport = httpx.MockTransport(lambda req: seen.append(req.url.host) or httpx.Response(200, text="ok"))
    policy = Policy(frozenset({"rebind.example"}))
    toctou = check_then_fetch("http://rebind.example/", policy, resolver, transport)
    assert seen[-1] == "127.0.0.1" and toctou.hops[-1].endswith("127.0.0.1 (used)")
    fetch_fixed("http://rebind.example/", policy, resolver, transport)
    assert seen[-1] == "93.184.215.14"      # the checked address, the second answer is never asked


def test_https_sends_sni_and_host_for_the_name_not_the_ip():
    seen = {}

    def handler(req):
        seen.update(host=req.headers["host"], sni=req.extensions.get("sni_hostname"), ip=req.url.host)
        return httpx.Response(200, text="ok")

    fetch_fixed("https://cdn.example.com/a", Policy(frozenset({"cdn.example.com"})), lambda h: ["93.184.215.14"],
                httpx.MockTransport(handler))
    assert seen == {"host": "cdn.example.com", "sni": "cdn.example.com", "ip": "93.184.215.14"}


def test_http_endpoints(lab):
    client = TestClient(create_app(lab["policy"], lab["resolver"]))
    assert client.get("/healthz").json() == {"status": "ok"}
    assert "LAB-FAKE" in client.post("/vulnerable/preview", json={"url": lab["meta_url"]}).json()["body"]
    assert client.post("/naive/preview", json={"url": lab["meta_url"]}).status_code == 400
    assert client.post("/fixed/preview", json={"url": lab["meta_url"]}).status_code == 400
    assert client.post("/fixed/preview", json={"url": f"{lab['cdn']}/logo.txt"}).json()["body"] == "public logo bytes"
    assert client.post("/vulnerable/preview", json={"url": "http://127.0.0.1:1/"}).status_code == 502
    down = TestClient(create_app(Policy(frozenset({"cdn.lab.test"}), frozenset({1}), lab_public_nets=lab["policy"].lab_public_nets),
                                 lab["resolver"])).post("/fixed/preview", json={"url": "http://cdn.lab.test:1/"})
    assert (down.status_code, down.json()) == (502, {"detail": "upstream error"})


def test_the_time_limit_covers_the_whole_reply(lab):
    policy = replace(lab["policy"], timeout=0.5)
    start = time.monotonic()
    with pytest.raises(httpx.TimeoutException):
        fetch_fixed(f"{lab['cdn']}/drip", policy, lab["resolver"])
    assert time.monotonic() - start < 10


@pytest.mark.parametrize("status", [300, 304])
def test_a_redirect_without_a_location_is_an_ordinary_answer(status):
    client = TestClient(create_app(Policy(frozenset({"cdn.example.com"})), lambda host: ["93.184.215.14"],
                                   httpx.MockTransport(lambda req: httpx.Response(status))), raise_server_exceptions=False)
    assert client.post("/fixed/preview", json={"url": "http://cdn.example.com/"}).json()["status"] == status


def test_a_small_compressed_reply_cannot_unpack_into_a_large_one():
    bomb = gzip.compress(gzip.compress(b"0" * 50_000_000))      # a few hundred bytes, "gzip, gzip"
    transport = httpx.MockTransport(lambda req: httpx.Response(200, headers={"Content-Encoding": "gzip, gzip"},
                                                               stream=httpx.ByteStream(bomb)))
    tracemalloc.start()
    try:
        with pytest.raises(Blocked, match="compressed"):
            fetch_fixed("http://cdn.example.com/", Policy(frozenset({"cdn.example.com"})), lambda h: ["93.184.215.14"], transport)
        assert len(bomb) < 1000 and tracemalloc.get_traced_memory()[1] < 5_000_000
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize("url", ["http://[::1", "http://cdn.lab.test:port/", "http://127.0.0.1/", "", "x"])
def test_fixed_answers_every_refusal_the_same_way(lab, url, caplog):
    client = TestClient(create_app(lab["policy"], lab["resolver"]), raise_server_exceptions=False)
    r = client.post("/fixed/preview", json={"url": url})
    assert (r.status_code, r.json()) == (400, {"detail": "this URL cannot be previewed"})
    assert "preview refused" in caplog.text          # the reason is for the log, not for the caller


def test_policy_from_env():
    policy, resolver = policy_from_env({"SSRF_ALLOWED_HOSTS": "a.test, b.test", "SSRF_ALLOWED_PORTS": "80,8080",
                                        "SSRF_LAB_HOSTS": "a.test=127.0.0.2", "SSRF_LAB_PUBLIC_NETS": "127.0.0.2/32"})
    assert policy.allowed_hosts == {"a.test", "b.test"} and 8080 in policy.allowed_ports
    assert resolver("a.test") == ["127.0.0.2"]
    default, _ = policy_from_env({})
    assert default.allowed_hosts == {"cdn.example.com"} and default.lab_public_nets == ()
