"""Regression: the decision table and a device-flow polling transcript, against golden files.

Author: Animesh Kumar Dubey
"""

from testkit import golden

from oauth_flows.decision import EXAMPLES, FLOWS, advise
from oauth_flows.device import poll_for_token


def test_decision_table_matches_golden():
    golden(__file__, "decisions.json", {
        "flows": FLOWS,
        "examples": [{"client": p.name, **advise(p).as_dict()} for p in EXAMPLES],
    })


def test_device_poll_transcript_matches_golden():
    script = ["authorization_pending", "authorization_pending", "slow_down", "authorization_pending", None]
    now = [0.0]

    def post(form):
        e = script.pop(0)
        return (200, {"access_token": "at", "token_type": "Bearer"}) if e is None else (400, {"error": e})

    def sleep(s):
        now[0] += s

    result = poll_for_token(post, "flows-tv", "device-code", interval=5, sleep=sleep, clock=lambda: now[0])
    golden(__file__, "device_poll.json", {"polls": result.polls, "waited_s": result.waited})
