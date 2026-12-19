"""Regression: a theft scenario's event log and the claims of an exchanged token, against golden files.

Author: Animesh Kumar Dubey
"""

import pytest

from oauth_refresh_exchange.exchange import ExchangePolicy
from oauth_refresh_exchange.rotation import InvalidGrant, RefreshTokenStore
from testkit import golden


def test_theft_scenario_matches_golden():
    s = RefreshTokenStore(clock=lambda: 0.0)
    log = []
    t1 = s.issue("alice", "spa", "orders.read")
    t2, _ = s.rotate(t1, "spa")
    log.append("client refreshes: ok")
    for who, token in (("attacker replays the stolen first token", t1), ("client refreshes again", t2),
                       ("attacker tries the client's newest token", t2)):
        with pytest.raises(InvalidGrant) as e:
            s.rotate(token, "spa")
        log.append(f"{who}: {e.value}")
    golden(__file__, "theft.json", {"log": log, "events": s.events,
                                    "family_revoked": all(f.revoked for f in s.families.values())})


def test_exchanged_claims_match_golden():
    subject = {"iss": "http://idp", "sub": "alice", "aud": ["orders-api", "account"], "exp": 1_000_120,
               "act": {"sub": "edge-gateway"}}
    golden(__file__, "exchanged.json", ExchangePolicy().exchange(subject, "orders-api", "inventory-api", None, 1_000_000))
