"""Regression: the BFF's cookies (names and attributes, not values) and the mTLS outcome table.

Author: Animesh Kumar Dubey
"""

import importlib.util
from pathlib import Path

import httpx

from oauth_bff_mtls.certs import Ca
from testkit import golden

_unit = Path(__file__).resolve().parents[1] / "unit" / "test_bff_mtls_unit.py"
_spec = importlib.util.spec_from_file_location("bff_unit_helpers", _unit)
helpers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(helpers)


def attributes(set_cookie: str) -> dict:
    name, *attrs = [p.strip() for p in set_cookie.split(";")]
    return {"name": name.split("=")[0], "attributes": sorted(a for a in attrs if not a.lower().startswith(("expires", "max-age")))}


def test_cookies_match_golden():
    op, _, browser = helpers.make()
    to_op, cb = helpers.sign_in(op, browser)
    out = browser.post("/bff/logout", headers={"X-CSRF": "1", "Origin": helpers.ORIGIN})
    golden(__file__, "cookies.json", {"login transaction": attributes(to_op.headers["set-cookie"]),
                                      "session": attributes(cb.headers.get_list("set-cookie")[0]),
                                      "logout": attributes(out.headers["set-cookie"])})


def test_mtls_outcomes_match_golden(tmp_path):
    ca, rogue = Ca(), Ca("rogue CA")
    pki = {"ca": ca.write(tmp_path), "server": ca.issue("orders", server=True).write(tmp_path, "server")}
    for name, issued in {"bff": ca.issue("bff"), "batch": ca.issue("batch"), "rogue": rogue.issue("bff")}.items():
        pki[name] = issued.write(tmp_path, name)
    rows = {}
    with helpers.serve(pki) as srv:
        for who in ("bff", "batch", "rogue", None):
            try:
                r = helpers.get(pki, srv.url, who)
                rows[str(who)] = {"status": r.status_code, "error": r.json().get("error")}
            except (httpx.ConnectError, httpx.ReadError, httpx.RemoteProtocolError):
                rows[str(who)] = {"status": None, "error": "TLS handshake failed"}
    golden(__file__, "mtls.json", rows)
