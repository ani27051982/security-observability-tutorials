"""Recorded A03 outcomes: the attack matrix for both apps and the typosquat verdicts for a list of names.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import owasp_a03_attacks as attacks
from fastapi.testclient import TestClient
from owasp_a03_fixed import app as fixed_app
from owasp_a03_fixed import supply as fixed
from owasp_a03_vuln import app as vuln_app
from testkit import golden

CANDIDATES = ["requests", "reqeusts", "request", "requestss", "python-requests", "acme-billing-utils",
              "acme_billing_utils", "acmebillingutils", "acme-biling-utils", "acme-billing-util", "urllib3", "django"]


def test_attack_matrix():
    w = attacks.world()
    clients = {"vulnerable": TestClient(vuln_app.create_app(w["catalog"])),
               "fixed": TestClient(fixed_app.create_app(w["catalog"], fixed.Policy(w["routes"], w["lock"]),
                                                        w["trusted_keys"]))}
    golden(__file__, "attack_matrix.json", {k: attacks.run_all(c, w) for k, c in clients.items()})


def test_typosquat_verdicts():
    known = ["requests", "acme-billing-utils"]
    golden(__file__, "typosquat_verdicts.json",
           {n: fixed.typosquat_of(fixed.normalize(n), known) for n in CANDIDATES})
