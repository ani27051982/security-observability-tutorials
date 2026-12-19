"""Regression: the attack matrix (attack x validator -> accepted or the rejection reason).

Author: Animesh Kumar Dubey
"""

import re

from testkit import golden

from jwt_pitfalls import attacks
from jwt_pitfalls.lab import AUDIENCE, ISSUER, ROBOTS, Lab
from jwt_pitfalls.naive import Rejected as NaiveRejected
from jwt_pitfalls.strict import Rejected

ADMIN = {"iss": ISSUER, "aud": AUDIENCE, "sub": "attacker", "role": "admin"}


def outcome(validator, token):
    try:
        claims = validator.validate(token)
        return f"ACCEPTED as {claims.get('role', 'user')}"
    except NaiveRejected:
        return "rejected (the key lookup failed)"
    except Rejected as e:
        return "rejected: " + re.sub(r":.*", "", str(e)) if "Error" in str(e) else f"rejected: {e}"


def test_attack_matrix():
    t = 1_800_000_000.0
    lab = Lab(clock=lambda: t)
    tokens = {
        "legitimate token": lab.issue("alice"),
        "alg none": attacks.alg_none(ADMIN),
        "alg confusion (RS256 public key as HS256 secret)": attacks.alg_confusion(lab.public_pem, ADMIN),
        "kid path traversal (../public/robots.txt)": attacks.kid_path_traversal(ROBOTS, ADMIN),
        "kid SQL injection (UNION SELECT)": attacks.kid_sql_injection(ADMIN),
        "no exp claim": lab.issue("alice", omit=("exp",)),
        "aud of another API": lab.issue("alice", aud="billing-api"),
        "iss of another tenant": lab.issue("alice", iss="https://tenant-b.issuer.lab.test"),
        "expired an hour ago": lab.issue("alice", skew=-3600),
        "issuer clock 20 s ahead": lab.issue("alice", skew=20),
        "issuer clock 90 s ahead": lab.issue("alice", skew=90),
    }
    matrix = {name: {"naive (SQL keys)": outcome(lab.naive_sql, tok), "naive (file keys)": outcome(lab.naive_files, tok),
                     "strict": outcome(lab.strict, tok)} for name, tok in tokens.items()}
    golden(__file__, "attack_matrix.json", matrix)
