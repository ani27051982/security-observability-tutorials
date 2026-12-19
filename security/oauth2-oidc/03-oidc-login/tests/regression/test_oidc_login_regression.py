"""Regression: which ID token defect produces which refusal, and what /me exposes, against golden files.

Author: Animesh Kumar Dubey
"""

import importlib.util
from pathlib import Path

from testkit import golden

from oauth_testkit import FakeOP, RsaKey

_unit = Path(__file__).resolve().parents[1] / "unit" / "test_oidc_login_unit.py"
_spec = importlib.util.spec_from_file_location("oidc_login_unit_helpers", _unit)
helpers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(helpers)

DEFECTS = {
    "none (a good token)": {},
    "issuer of another provider": {"iss": "http://evil.test/realms/test"},
    "audience of another client": {"aud": "another-client"},
    "authorized party is another client": {"aud": ["oidc-web", "x"], "azp": "x"},
    "expired (exp in 1970)": {"exp": 1},
    "issued in the future (iat in 2100)": {"iat": 4102444800},
    "nonce of another login": {"nonce": "other"},
    "no nonce": {"nonce": None},
    "at_hash of another access token": {"at_hash": "AAAAAAAAAAAAAAAAAAAAAA"},
}


def test_id_token_defects_and_refusals_match_golden():
    rows = {}
    for name, override in DEFECTS.items():
        op, browser = helpers.make()
        op.id_token_overrides = override
        r = helpers.login(op, browser)
        rows[name] = {"status": r.status_code, "result": r.json()["error"] if r.status_code != 302 else "signed in"}
    op, browser = helpers.make()
    op.signing_key = RsaKey(kid="op-1")
    rows["signed with another key, same kid"] = {"status": 401, "result": helpers.login(op, browser).json()["error"]}
    golden(__file__, "id_token_checks.json", rows)


def test_me_exposes_claims_and_no_tokens():
    op, browser = helpers.make(FakeOP(helpers.ISSUER, user="bob"))
    helpers.login(op, browser)
    me = browser.get("/me").json()
    golden(__file__, "me_fields.json", {"fields": sorted(me), "username": me["username"]})
