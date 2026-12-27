"""Exploit tests for A07 Authentication Failures: each attack works on vulnerable/, fails on fixed/.

Author: Animesh Kumar Dubey
"""

import ast
import inspect
import random
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

import owasp_a07_fixed.app as fixed_app
import owasp_a07_vuln.app as vuln_app

USERS = {"alice": "correct-horse-battery-staple-9", "bob": "Password1"}  # bob predates the policy
T0 = 1_767_225_600.0  # 2026-01-01T00:00:00Z


class FakeClock:
    def __init__(self):
        self.now = T0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def vuln(clock):
    return TestClient(vuln_app.create_app(users=USERS, clock=clock, scrypt_p=1))


@pytest.fixture
def fixed(clock):
    # https so the client sends the Secure __Host- cookie back, as a browser would
    return TestClient(fixed_app.create_app(users=USERS, clock=clock, scrypt_p=1), base_url="https://testserver")


def login(c, user, pw):
    return c.post("/login", json={"username": user, "password": pw})


def combo_list():
    """30 pairs from 'a breach elsewhere': 24 misses, then bob's reused password at position 25."""
    pairs = [(f"user{i:02d}", "hunter2") for i in range(20)] + [("alice", f"guess{i}") for i in range(4)]
    return pairs + [("bob", "Password1")] + [("carol", "x")] * 5


# --- 0. TOTP itself (RFC 6238 appendix B, SHA-1, 8 digits) -------------------------------
@pytest.mark.parametrize("t,code", [(59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924")])
@pytest.mark.parametrize("module", [vuln_app, fixed_app])
def test_totp_matches_rfc_6238_vectors(module, t, code):
    assert module.totp(b"12345678901234567890", t, digits=8) == code


# --- 1. credential stuffing and enumeration -------------------------------------------------
def test_credential_stuffing_succeeds_and_enumerates_users_on_vulnerable(vuln):
    results = [(u, login(vuln, u, p).status_code) for u, p in combo_list()]
    assert ("bob", 200) in results
    assert {code for u, code in results if u.startswith("user")} == {404}  # "no such user"
    assert {code for u, code in results if u == "alice"} == {401}  # "wrong password": alice exists
    assert 429 not in {code for _, code in results}  # 30 attempts, no friction at all


def test_credential_stuffing_hits_the_client_throttle_before_the_match_on_fixed(fixed):
    results = [login(fixed, u, p) for u, p in combo_list()]
    codes = [r.status_code for r in results]
    assert codes[:20] == [401] * 20 and set(codes[20:]) == {429}  # bob's pair (25th) is never checked
    assert {r.json()["detail"] for r in results[:20]} == {"invalid username or password"}
    assert int(results[20].headers["Retry-After"]) == 600


def test_per_username_lockout_is_the_same_for_real_and_unknown_users_on_fixed(fixed, clock):
    for name in ("alice", "nobody"):
        for _ in range(5):
            assert login(fixed, name, "wrong-password").status_code == 401
        locked = login(fixed, name, "wrong-password")
        assert locked.status_code == 429 and locked.headers["Retry-After"] == "900"
    assert login(fixed, "alice", USERS["alice"]).status_code == 429  # even the right password waits
    clock.now += 15 * 60
    assert login(fixed, "alice", USERS["alice"]).status_code == 200


def test_successful_login_resets_the_failure_count_on_fixed(fixed):
    for _ in range(4):
        login(fixed, "alice", "nope")
    assert login(fixed, "alice", USERS["alice"]).status_code == 200
    for _ in range(4):
        assert login(fixed, "alice", "nope").status_code == 401


def test_correct_logins_do_not_use_up_the_client_throttle_on_fixed(fixed):
    assert {login(fixed, "alice", USERS["alice"]).status_code for _ in range(25)} == {200}


def in_parallel(jobs):
    """Runs the jobs in one thread each, released together, and returns their results."""
    gate = threading.Barrier(len(jobs))
    with ThreadPoolExecutor(len(jobs)) as pool:
        return list(pool.map(lambda job: (gate.wait(), job())[1], jobs))


def test_parallel_guesses_do_not_slip_past_the_lockout_on_fixed(fixed):
    # The hash takes long enough for most of them to pass a check that only counts finished failures.
    codes = in_parallel([lambda: login(fixed, "alice", "wrong-password").status_code] * 15)
    assert sorted(codes) == [401] * 5 + [429] * 10


def test_made_up_names_do_not_fill_the_memory_on_fixed(fixed, clock):
    counters = fixed.app.state.failures
    answers = [login(fixed, f"no-such-user-{i}", "x").status_code for i in range(60)]
    assert answers == [401] * 20 + [429] * 40
    assert len(counters["user"]) == 20 and len(counters["client"]) == 1  # a refused attempt leaves nothing behind
    clock.now += 15 * 60  # every window is over: the next attempt, whoever makes it, clears what has expired
    other = TestClient(fixed.app, base_url="https://testserver", client=("192.0.2.7", 50000))
    assert login(other, "alice", USERS["alice"]).status_code == 200
    assert {name: len(c) for name, c in counters.items()} == {"user": 0, "client": 0, "mfa": 0}


def test_a_client_whose_last_attempt_was_taken_back_expires_too_on_fixed(fixed, clock):
    """A right password takes the client's latest attempt back, so its latest failure can be older than its neighbour's."""
    ours, other, third = (TestClient(fixed.app, base_url="https://testserver", client=(f"192.0.2.{i}", 1)) for i in (1, 2, 3))
    login(ours, "eve", "x")
    clock.now += 50
    login(other, "mallory", "x")
    clock.now += 50
    login(ours, "alice", USERS["alice"])
    for _ in range(5):
        login(third, "bob", "x")
    clock.now += 505  # our failure is out of the client window, the other client's, 50 s younger, is not
    assert login(ours, "bob", "x").status_code == 429  # refused for the name: nothing is counted for the client
    assert "192.0.2.1" not in fixed.app.state.failures["client"]
    clock.now += 50
    assert login(third, "carol", "x").status_code == 401


def test_long_names_are_refused_before_they_are_remembered_on_fixed(fixed):
    assert login(fixed, "x" * 128, "wrong").status_code == 401
    assert login(fixed, "x" * 129, "wrong").status_code == 422
    assert [len(name) for name in fixed.app.state.failures["user"]] == [128]


def test_forgetting_expired_failures_changes_no_answer_on_fixed(clock, monkeypatch):
    """1,500 random logins, compared with counters that never forget anything."""
    monkeypatch.setattr(fixed_app, "hash_password", lambda password, salt, p: password.encode())
    app = fixed_app.create_app(users=USERS, clock=clock)
    clients = {ip: TestClient(app, base_url="https://testserver", client=(ip, 50000)) for ip in ("192.0.2.1", "192.0.2.2")}
    history, rng, seen = [], random.Random(7), {200: 0, 401: 0, 429: 0}

    def recent(field, value, window):
        return sum(1 for h in history if h[field] == value and h["at"] > clock.now - window)

    for _ in range(1500):
        clock.now += rng.choice([0, 1, 5, 30, 60, 240])
        ip, user, right = rng.choice(list(clients)), rng.choice(["alice", "bob", "eve", "mallory"]), rng.random() < 0.05
        locked = recent("user", user, 15 * 60) >= 5 or recent("ip", ip, 10 * 60) >= 20
        ok = right and user in USERS
        status = login(clients[ip], user, USERS[user] if ok else "wrong").status_code
        assert status == (429 if locked else 200 if ok else 401)
        seen[status] += 1
        if status == 401:
            history.append({"user": user, "ip": ip, "at": clock.now})
        elif status == 200:
            for h in history:
                h["user"] = None if h["user"] == user else h["user"]  # the name starts again, the client does not
    assert min(seen.values()) > 10, seen


def test_text_that_is_not_valid_unicode_is_a_wrong_password_or_code_on_fixed(clock):
    """JSON can carry half a surrogate pair, which plain UTF-8 refuses: that used to be a 500."""
    c = TestClient(fixed_app.create_app(users=USERS, clock=clock, scrypt_p=1), base_url="https://testserver",
                   raise_server_exceptions=False)
    json_type = {"content-type": "application/json"}
    r = c.post("/login", content=r'{"username": "alice", "password": "\ud800"}', headers=json_type)
    assert r.status_code == 401 and r.json()["detail"] == "invalid username or password"
    login(c, "alice", USERS["alice"])
    assert c.post("/mfa", content=r'{"code": "\ud800"}', headers=json_type).json()["detail"] == "wrong code"


# --- 2. timing oracle for usernames -------------------------------------------------------
def median_ms(c, user, n=7):
    samples = []
    for _ in range(n):
        start = time.perf_counter()
        login(c, user, "not-the-password")
        samples.append((time.perf_counter() - start) * 1000)
    return statistics.median(samples)


def test_unknown_user_answers_much_faster_on_vulnerable(vuln):
    known, unknown = median_ms(vuln, "alice"), median_ms(vuln, "nobody")
    assert known - unknown > 20 and known > 4 * unknown  # one scrypt (~30 ms) versus a dict lookup


def test_unknown_user_costs_one_hash_too_on_fixed():
    c = TestClient(fixed_app.create_app(users=USERS, scrypt_p=1), base_url="https://testserver")
    known, unknown = median_ms(c, "alice", n=4), median_ms(c, "nobody", n=4)
    assert 0.5 < known / unknown < 2


# --- 3. session fixation ----------------------------------------------------------------------
def test_planted_session_id_is_logged_in_as_the_victim_on_vulnerable(vuln):
    attacker = vuln
    planted = attacker.get("/login").cookies["sid"]  # the attacker's own pre-login session
    victim = TestClient(vuln.app)
    victim.cookies.set("sid", planted)  # e.g. a link with the id, or a cookie set by a sibling subdomain
    assert login(victim, "alice", USERS["alice"]).status_code == 200
    attacker.cookies.set("sid", planted)
    assert attacker.get("/me").json() == {"user": "alice", "mfa": False}


def test_login_issues_a_new_session_and_drops_the_planted_one_on_fixed(fixed):
    assert "set-cookie" not in fixed.get("/login").headers  # no session before authentication
    fixed.app.state.sessions["planted-by-attacker"] = {"user": None, "stage": "mfa_pending", "seen": T0,
                                                       "mfa_attempts": 0}
    victim = TestClient(fixed.app, base_url="https://testserver")
    victim.cookies.set("__Host-sid", "planted-by-attacker")
    r = login(victim, "alice", USERS["alice"])
    new_sid = r.cookies["__Host-sid"]
    assert new_sid != "planted-by-attacker" and len(new_sid) >= 43
    assert "planted-by-attacker" not in fixed.app.state.sessions
    cookie = r.headers["set-cookie"].lower()
    for attribute in ("httponly", "secure", "samesite=lax", "path=/"):
        assert attribute in cookie
    assert "domain=" not in cookie


# --- 4. password policy ------------------------------------------------------------------------
def test_vulnerable_accepts_123456(vuln):
    assert vuln.post("/register", json={"username": "carol", "password": "123456"}).status_code == 201
    assert vuln.post("/register", json={"username": "carol", "password": "x"}).status_code == 409


@pytest.mark.parametrize("password,reason", [
    ("123456", "12 to 128 characters"),
    ("x" * 129, "12 to 128 characters"),
    ("Password123!", "common passwords"),
    ("CORRECT-HORSE-BATTERY-STAPLE", "common passwords"),
    ("carol-was-here-2026", "must not contain the username"),
])
def test_fixed_rejects_weak_passwords(fixed, password, reason):
    r = fixed.post("/register", json={"username": "carol", "password": password})
    assert r.status_code == 422 and reason in r.json()["detail"]


def test_fixed_accepts_a_long_unique_passphrase(fixed):
    body = {"username": "carol", "password": "plum-tractor-anvil-77"}
    assert fixed.post("/register", json=body).status_code == 201
    assert fixed.post("/register", json=body).status_code == 409
    assert login(fixed, "carol", "plum-tractor-anvil-77").status_code == 200


def test_two_registrations_at_once_keep_the_first_password_on_fixed(fixed, monkeypatch):
    """Hashing takes about 150 ms, long enough for a second registration to pass the "username taken" check."""
    both_hashing, real_hash = threading.Barrier(2, timeout=10), fixed_app.hash_password

    def slow_hash(*args):
        both_hashing.wait()
        return real_hash(*args)

    passwords = ["plum-tractor-anvil-77", "someone-else-entirely-5"]
    with monkeypatch.context() as m:
        m.setattr(fixed_app, "hash_password", slow_hash)
        codes = in_parallel([lambda pw=pw: fixed.post("/register", json={"username": "carol", "password": pw}).status_code
                             for pw in passwords])
    assert sorted(codes) == [201, 409]
    assert login(fixed, "carol", passwords[codes.index(201)]).status_code == 200


# --- 5. MFA that is required, rate limited and not replayable -----------------------------
def code_for(client, user, clock):
    return vuln_app.totp(client.app.state.accounts[user].totp_secret, clock.now)


def wrong_code(right):
    return "000000" if right != "000000" else "111111"


def test_password_alone_reaches_me_on_vulnerable(vuln, clock):
    login(vuln, "alice", USERS["alice"])
    assert vuln.get("/me").json() == {"user": "alice", "mfa": False}
    assert vuln.post("/mfa", json={"code": wrong_code(code_for(vuln, "alice", clock))}).status_code == 401
    assert vuln.post("/mfa", json={"code": code_for(vuln, "alice", clock)}).json() == {"mfa": True}


def test_vulnerable_mfa_and_me_need_a_session(vuln):
    assert vuln.post("/mfa", json={"code": "123456"}).status_code == 401
    assert vuln.get("/me").status_code == 401
    assert login(vuln, "alice", "wrong").status_code == 401
    assert vuln.get("/healthz").json() == {"status": "ok"}


def test_vulnerable_allows_unlimited_code_guesses(vuln, clock):
    login(vuln, "alice", USERS["alice"])
    right = code_for(vuln, "alice", clock)
    wrong = [f"{i:06d}" for i in range(30) if f"{i:06d}" != right]
    assert {vuln.post("/mfa", json={"code": c}).status_code for c in wrong} == {401}
    assert vuln.post("/mfa", json={"code": right}).status_code == 200  # still allowed after 29 misses


def test_me_needs_the_second_factor_on_fixed(fixed, clock):
    first = login(fixed, "alice", USERS["alice"]).cookies["__Host-sid"]
    assert fixed.get("/me").status_code == 401
    assert fixed.post("/mfa", json={"code": wrong_code(code_for(fixed, "alice", clock))}).status_code == 401
    r = fixed.post("/mfa", json={"code": code_for(fixed, "alice", clock)})
    assert r.json() == {"mfa": True} and r.cookies["__Host-sid"] != first  # new id after MFA too
    assert fixed.get("/me").json() == {"user": "alice", "mfa": True}
    assert fixed.post("/mfa", json={"code": "123456"}).status_code == 401  # already done


def test_codes_from_the_neighbouring_step_work_and_replays_do_not_on_fixed(fixed, clock):
    login(fixed, "alice", USERS["alice"])
    previous = vuln_app.totp(fixed.app.state.accounts["alice"].totp_secret, clock.now - 30)
    assert fixed.post("/mfa", json={"code": previous}).status_code == 200  # 30 s of clock drift
    fixed.post("/logout")
    login(fixed, "alice", USERS["alice"])
    assert fixed.post("/mfa", json={"code": previous}).status_code == 401  # same code, second time


def test_five_wrong_codes_end_the_session_on_fixed(fixed, clock):
    login(fixed, "alice", USERS["alice"])
    right = code_for(fixed, "alice", clock)
    wrong = [f"{i:06d}" for i in range(10) if f"{i:06d}" != right][:5]
    codes = [fixed.post("/mfa", json={"code": c}) for c in wrong]
    assert [r.status_code for r in codes] == [401] * 5
    assert codes[-1].json()["detail"] == "too many wrong codes, log in again"
    assert fixed.post("/mfa", json={"code": right}).json()["detail"] == "log in first"


def wrong_codes(client, user, clock, n):
    """n codes that no accepted time step (one either side of now) would match."""
    secret = client.app.state.accounts[user].totp_secret
    valid = {vuln_app.totp(secret, clock.now + drift) for drift in (-30, 0, 30)}
    return [c for c in (f"{i:06d}" for i in range(n + 3)) if c not in valid][:n]


def guess_with_new_logins(client, guesses):
    """What an attacker who has the password does: five guesses, log in again, five more."""
    answers = []
    for i, code in enumerate(guesses):
        if i % 5 == 0:
            assert login(client, "alice", USERS["alice"]).status_code == 200
        answers.append(client.post("/mfa", json={"code": code}))
    return answers


def test_code_guesses_stop_after_ten_however_often_the_attacker_logs_in_on_fixed(fixed, clock):
    owner = TestClient(fixed.app, base_url="https://testserver")
    login(owner, "alice", USERS["alice"])
    assert owner.post("/mfa", json={"code": code_for(fixed, "alice", clock)}).status_code == 200
    clock.now += 60
    answers = guess_with_new_logins(fixed, wrong_codes(fixed, "alice", clock, 30))
    assert [r.status_code for r in answers] == [401] * 10 + [429] * 20
    assert answers[10].headers["Retry-After"] == "86400" and answers[10].json()["detail"] == "too many wrong codes"
    assert fixed.post("/mfa", json={"code": code_for(fixed, "alice", clock)}).status_code == 429  # a hit does not count now
    assert owner.get("/me").status_code == 200  # a session that finished MFA before is not affected
    assert login(fixed, "bob", USERS["bob"]).status_code == 200
    assert fixed.post("/mfa", json={"code": code_for(fixed, "bob", clock)}).status_code == 200  # counted per user


def test_wrong_codes_are_forgotten_after_a_day_or_a_right_code_on_fixed(fixed, clock):
    assert {r.status_code for r in guess_with_new_logins(fixed, wrong_codes(fixed, "alice", clock, 9))} == {401}
    assert fixed.post("/mfa", json={"code": code_for(fixed, "alice", clock)}).status_code == 200  # the 10th try, right
    clock.now += 60
    guess_with_new_logins(fixed, wrong_codes(fixed, "alice", clock, 10))
    login(fixed, "alice", USERS["alice"])
    clock.now += 60
    waiting = fixed.post("/mfa", json={"code": code_for(fixed, "alice", clock)})
    assert waiting.status_code == 429 and waiting.headers["Retry-After"] == str(86400 - 60)
    clock.now += 86400 - 60
    login(fixed, "alice", USERS["alice"])
    assert fixed.post("/mfa", json={"code": code_for(fixed, "alice", clock)}).status_code == 200


@pytest.fixture
def slow_totp(monkeypatch):
    """Stretches the moment between the check and the count, so a race shows on every run."""
    real = fixed_app.totp
    monkeypatch.setattr(fixed_app, "totp", lambda *a: (time.sleep(0.005), real(*a))[1])


def test_parallel_sessions_share_one_count_of_wrong_codes_on_fixed(fixed, clock, slow_totp):
    browsers = [TestClient(fixed.app, base_url="https://testserver") for _ in range(6)]
    for b in browsers:
        assert login(b, "alice", USERS["alice"]).status_code == 200
    guesses = wrong_codes(fixed, "alice", clock, 4)
    results = in_parallel([lambda b=b: [b.post("/mfa", json={"code": c}).status_code for c in guesses] for b in browsers])
    codes = [code for result in results for code in result]
    assert sorted(codes) == [401] * 10 + [429] * 14


def test_parallel_guesses_in_one_session_stop_at_five_and_one_code_works_once_on_fixed(fixed, clock, slow_totp):
    def same_session_guess(sid, code):
        c = TestClient(fixed.app, base_url="https://testserver", cookies={"__Host-sid": sid})
        return c.post("/mfa", json={"code": code}).json().get("detail", "accepted")

    sid = login(fixed, "alice", USERS["alice"]).cookies["__Host-sid"]
    details = in_parallel([lambda c=c: same_session_guess(sid, c) for c in wrong_codes(fixed, "alice", clock, 9)])
    assert sorted(details) == ["log in first"] * 4 + ["too many wrong codes, log in again"] + ["wrong code"] * 4

    right = code_for(fixed, "alice", clock)
    others = [TestClient(fixed.app, base_url="https://testserver") for _ in range(4)]
    sids = [login(c, "alice", USERS["alice"]).cookies["__Host-sid"] for c in others]
    details = in_parallel([lambda s=s: same_session_guess(s, right) for s in sids])
    assert sorted(details) == ["accepted"] + ["wrong code"] * 3  # one use per code, also at the same instant


def test_a_code_that_is_not_ascii_is_a_wrong_code_on_fixed(fixed):
    login(fixed, "alice", USERS["alice"])
    assert fixed.post("/mfa", json={"code": "\u0661\u0662\u0663\u0664\u0665\u0666"}).json()["detail"] == "wrong code"


def test_idle_session_expires_and_logout_ends_it_on_fixed(fixed, clock):
    login(fixed, "alice", USERS["alice"])
    fixed.post("/mfa", json={"code": code_for(fixed, "alice", clock)})
    clock.now += 14 * 60
    assert fixed.get("/me").status_code == 200  # activity refreshes the idle timer
    clock.now += 16 * 60
    assert fixed.get("/me").status_code == 401
    login(fixed, "alice", USERS["alice"])
    assert fixed.post("/logout").status_code == 204
    assert fixed.post("/mfa", json={"code": "123456"}).status_code == 401
    assert fixed.get("/login").json() == {"form": "username, password"} and fixed.get("/healthz").status_code == 200


def test_sessions_nobody_comes_back_to_do_not_stay_in_memory_on_fixed(fixed, clock):
    for i in range(20):  # e.g. a script with one valid account, or browsers that were simply closed
        assert login(TestClient(fixed.app, base_url="https://testserver"), "alice", USERS["alice"]).status_code == 200
        clock.now += 1
    first = login(fixed, "bob", USERS["bob"]).cookies["__Host-sid"]
    clock.now += 14 * 60
    fixed.post("/mfa", json={"code": "not-a-code"})  # bob is still there: his session moves to the end of the line
    assert len(fixed.app.state.sessions) == 21
    clock.now += 2 * 60
    second = login(TestClient(fixed.app, base_url="https://testserver"), "bob", USERS["bob"]).cookies["__Host-sid"]
    assert list(fixed.app.state.sessions) == [first, second]


# --- the comparison itself: checked in the source, the difference is nanoseconds -------------
def _compares_code_with(module):
    tree = ast.parse(inspect.getsource(module))
    eq = any(isinstance(n, ast.Compare) and any(isinstance(op, ast.Eq) for op in n.ops)
             and "totp" in ast.unparse(n) for n in ast.walk(tree))
    digest = any(isinstance(n, ast.Call) and ast.unparse(n.func) == "hmac.compare_digest"
                 and "totp" in ast.unparse(n) for n in ast.walk(tree))
    return {"eq": eq, "compare_digest": digest}


def test_vulnerable_compares_the_code_with_eq_and_fixed_with_compare_digest():
    assert _compares_code_with(vuln_app) == {"eq": True, "compare_digest": False}
    assert _compares_code_with(fixed_app) == {"eq": False, "compare_digest": True}
