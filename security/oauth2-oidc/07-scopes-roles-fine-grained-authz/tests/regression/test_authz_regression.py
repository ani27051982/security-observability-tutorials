"""Regression: the policy's decision and reasons for every user, action and order, against a golden file.

Author: Animesh Kumar Dubey
"""

import importlib.util
from pathlib import Path

from oauth_authz.api import ORDERS
from oauth_authz.subject import subject_from_claims
from testkit import golden

_unit = Path(__file__).resolve().parents[1] / "unit" / "test_authz_unit.py"
_spec = importlib.util.spec_from_file_location("authz_unit_helpers", _unit)
helpers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(helpers)


def test_decision_matrix_matches_golden():
    rows = {}
    for user, claims in helpers.USERS.items():
        subject = subject_from_claims({**claims, "scope": helpers.SCOPES}).as_input()
        for action in ("read", "refund"):
            for oid, order in ORDERS.items():
                d = helpers.opa_eval({"subject": subject, "action": action,
                                      "resource": {k: order[k] for k in ("owner", "region", "amount")}})
                rows[f"{user} {action} order {oid} ({order['owner']}, {order['region']}, {order['amount']})"] = \
                    {"allow": d["allow"], "reasons": sorted(d["reasons"])}
    golden(__file__, "decisions.json", rows)
