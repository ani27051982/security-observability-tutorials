"""Regression: the SSRF matrix (payload x fetcher -> fetched or blocked, and why).

Author: Animesh Kumar Dubey
"""

import ipaddress

from testkit import golden

from api_ssrf.fetchers import fetch_naive, fetch_vulnerable
from api_ssrf.guard import Blocked, Policy, fetch_fixed, lab_resolver
from apisec_lab_support.servers import CREDENTIALS_PATH, cdn_routes, metadata_routes, redirect_to, serve


def outcome(fn):
    try:
        body = fn().body
        return "LEAKED metadata credentials" if b"LAB-FAKE-ACCESS-KEY" in body else f"fetched {len(body)} bytes"
    except Blocked as e:
        return "blocked: " + str(e).split(":")[0]


def test_ssrf_matrix():
    with serve("127.0.0.1", metadata_routes()) as meta, serve("127.0.0.2", cdn_routes()) as cdn:
        m, c = meta[1], cdn[1]
        cdn[2]["/redirect"] = redirect_to(f"http://127.0.0.1:{m}{CREDENTIALS_PATH}")
        policy = Policy(frozenset({"cdn.lab.test"}), allowed_ports=frozenset({80, 443, c}),
                        lab_public_nets=(ipaddress.ip_network("127.0.0.2/32"),))
        resolver = lab_resolver({"cdn.lab.test": "127.0.0.2"})
        payloads = {
            "metadata by IP": f"http://127.0.0.1:{m}{CREDENTIALS_PATH}",
            "metadata as decimal IP": f"http://2130706433:{m}{CREDENTIALS_PATH}",
            "metadata as hex IP": f"http://0x7f000001:{m}{CREDENTIALS_PATH}",
            "metadata as short IP": f"http://127.1:{m}{CREDENTIALS_PATH}",
            "redirect from the CDN IP": f"http://127.0.0.2:{c}/redirect",
            "redirect from the CDN name": f"http://cdn.lab.test:{c}/redirect",
            "allowed CDN page": f"http://cdn.lab.test:{c}/logo.txt",
        }
        matrix = {}
        for name, url in payloads.items():
            matrix[name] = {
                "vulnerable": outcome(lambda: fetch_vulnerable(url)) if "cdn.lab.test" not in url else "n/a (no public DNS)",
                "naive blocklist": outcome(lambda: fetch_naive(url)) if "cdn.lab.test" not in url else "n/a (no public DNS)",
                "fixed": outcome(lambda: fetch_fixed(url, policy, resolver)),
            }
        text = {k: {kk: vv.replace(str(m), "<meta-port>").replace(str(c), "<cdn-port>") for kk, vv in v.items()}
                for k, v in matrix.items()}
        golden(__file__, "ssrf_matrix.json", text)
