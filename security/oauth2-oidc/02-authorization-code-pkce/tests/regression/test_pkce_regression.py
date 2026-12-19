"""Regression: the outcome of every attack against the mini authorization server, against a golden file.

Author: Animesh Kumar Dubey
"""

from testkit import golden

from oauth_pkce import attacks


def test_attack_outcomes_match_golden():
    golden(__file__, "attacks.json", {
        "code_interception": [attacks.code_interception(p) for p in (False, True)],
        "login_csrf": [attacks.login_csrf(*a) for a in
                       [(False, False, False), (True, False, False), (False, True, False), (False, True, True)]],
        "redirect_manipulation": {m: attacks.redirect_manipulation(m) for m in ("prefix", "exact")},
        "token_endpoint": attacks.token_endpoint_checks(),
        "id_token_replay": [attacks.id_token_replay(n) for n in (True, False)],
    })
