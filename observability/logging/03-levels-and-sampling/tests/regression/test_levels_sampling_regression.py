"""Regression: the cost table of the five policies, and the sampling decisions Java must reproduce.

Author: Animesh Kumar Dubey
"""
from testkit import golden

from logs_sampling.app import POLICIES
from logs_sampling.cost import simulate, trace_ids
from logs_sampling.sampling import keep_trace


def test_cost_of_each_policy():
    golden(__file__, "policy_cost.json", {policy: simulate(policy) for policy in POLICIES})


def test_sampling_decisions_are_shared_with_java():
    # java/src/test reads this file and must make the same decision for every id
    ids = trace_ids(200, seed=42)
    golden(__file__, "sampling_decisions.json",
           {"rate": 0.25, "decisions": {t: keep_trace(t, 0.25) for t in ids}})
