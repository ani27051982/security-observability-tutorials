"""Regression: a credential-stuffing run against both login endpoints, second by second.

Author: Animesh Kumar Dubey

An attacker sends 5 login attempts per second for 10 minutes (sampled: the first 2 and every 30th second), rotating X-Forwarded-For, against
one account. We record how many guesses reach the password check on each path.
"""

from fastapi.testclient import TestClient
from testkit import golden

from api_rate_limit.api import create_app
from api_rate_limit.bucket import TokenBucket


def test_stuffing_run():
    t = [0.0]
    app = create_app(lambda cap, rate: TokenBucket(cap, rate, lambda: t[0]))
    client = TestClient(app, client=("127.0.0.1", 50000))
    timeline = {}
    seconds = [s for s in range(600) if s < 2 or s % 30 == 0]
    for second in seconds:
        t[0] = float(second)
        for i in range(5):
            xff = {"X-Forwarded-For": f"203.0.113.{(second * 5 + i) % 250}"}
            for path in ("/vulnerable/login", "/fixed/login"):
                client.post(path, json={"username": "alice", "password": f"guess-{second}-{i}"}, headers=xff)
        if second in (1, 60, 180, 360, 570):
            timeline[f"t={second:03d} s"] = dict(app.state.stats)
    golden(__file__, "stuffing.json", {"attempts_sent_per_path": 5 * len(seconds), "guesses_checked": timeline})
