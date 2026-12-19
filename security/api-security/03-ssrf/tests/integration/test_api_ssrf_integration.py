"""Integration: the Python and Java apps as processes, the "internet" on 127.0.0.2, metadata on 127.0.0.1.

Author: Animesh Kumar Dubey

The apps are started with the lab settings (``cdn.lab.test`` -> 127.0.0.2, treated as public).
Each payload goes over real HTTP to the three preview endpoints of each app.
"""

from pathlib import Path

import pytest
from testkit import http, serve_python

from apisec_lab_support import lesson_python, serve_java
from apisec_lab_support.servers import CREDENTIALS_PATH, cdn_routes, metadata_routes, redirect_to, serve

LESSON = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def lab():
    with serve("127.0.0.1", metadata_routes()) as meta, serve("127.0.0.2", cdn_routes()) as cdn:
        meta_url = f"http://127.0.0.1:{meta[1]}{CREDENTIALS_PATH}"
        cdn[2]["/redirect"] = redirect_to(meta_url)
        yield {"meta_url": meta_url, "cdn_port": cdn[1]}


@pytest.fixture(scope="module", params=["python", "java"])
def app(request, lab):
    port = lab["cdn_port"]
    if request.param == "python":
        env = {"SSRF_ALLOWED_HOSTS": "cdn.lab.test", "SSRF_ALLOWED_PORTS": f"80,443,{port}",
               "SSRF_LAB_HOSTS": "cdn.lab.test=127.0.0.2", "SSRF_LAB_PUBLIC_NETS": "127.0.0.2/32"}
        with serve_python("api_ssrf.api:app", cwd=lesson_python(__file__), env=env) as base:
            yield base
    else:
        props = {"lab.allowed-hosts": "cdn.lab.test", "lab.allowed-ports": f"80,443,{port}",
                 "lab.hosts": "cdn.lab.test=127.0.0.2", "lab.public-nets": "127.0.0.2/32"}
        with serve_java(LESSON, props) as base:
            yield base


def preview(app, variant, url):
    return http("POST", f"{app}/{variant}/preview", {"url": url})


def test_metadata_theft_and_the_naive_redirect_bypass(app, lab):
    code, body = preview(app, "vulnerable", lab["meta_url"])
    assert code == 200 and "LAB-FAKE-ACCESS-KEY" in body["body"]
    assert preview(app, "naive", lab["meta_url"])[0] == 400
    code, body = preview(app, "naive", f"http://127.0.0.2:{lab['cdn_port']}/redirect")
    assert code == 200 and "LAB-FAKE-ACCESS-KEY" in body["body"]


def test_fixed_serves_the_cdn_and_blocks_every_route_inside(app, lab):
    cdn = f"http://cdn.lab.test:{lab['cdn_port']}"
    code, body = preview(app, "fixed", f"{cdn}/logo.txt")
    assert (code, body["body"]) == (200, "public logo bytes")
    for url in (lab["meta_url"], f"{cdn}/redirect", f"http://127.0.0.2:{lab['cdn_port']}/redirect"):
        code, body = preview(app, "fixed", url)
        assert code == 400 and "LAB-FAKE" not in str(body), url
