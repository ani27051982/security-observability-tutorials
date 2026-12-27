"""Unit tests: every leak path is closed, the useful parts survive, and look-alikes are not masked.

Author: Animesh Kumar Dubey
"""
import io
import json
import logging
import random
import re
import time

import pytest
import structlog
from fastapi.testclient import TestClient

from logs_redaction.app import configure, create_app
from logs_redaction.corpus import leaked, make_corpus
from logs_redaction.redact import EMAIL, JWT, MASK, URL_CREDENTIALS, luhn_ok, redact_event, redact_text, redact_value


def drive(client: TestClient, c: dict) -> None:
    body = {"name": "Jane", "email": c["email"], "password": c["password"], "card_number": c["card"]}
    assert client.post("/signup", json=body).status_code == 201
    assert client.get("/profile", headers={"Authorization": f"Bearer {c['jwt']}", "Cookie": f"session={c['api_token']}"}).status_code == 200
    assert client.post("/pay", json={**body, "card_number": c["card_plain"]}).status_code == 402
    logging.getLogger("uvicorn.access").info('%s - "%s %s HTTP/%s" %d', "127.0.0.1:5000", "GET",
                                             f"/search?email={c['email']}&token={c['api_token']}", "1.1", 200)
    logging.getLogger("db").warning("connecting to postgresql://orders:%s@db:5432/orders", c["db_password"])
    structlog.get_logger("auth").info("token.issued", detail=f"issued {c['jwt']} to {c['email']}")


def run(redact: bool):
    out, c = io.StringIO(), make_corpus()
    configure(out, redact=redact)
    drive(TestClient(create_app()), c)
    return out.getvalue(), c


def test_without_redaction_every_secret_leaks():
    output, c = run(redact=False)
    assert set(leaked(output, c)) == set(c)  # all seven values, through six different paths


def test_with_redaction_nothing_leaks_and_lines_stay_useful():
    output, c = run(redact=True)
    assert leaked(output, c) == {}
    lines = [json.loads(line) for line in output.splitlines()]
    signup = next(e for e in lines if e["event"] == "signup.received")
    assert signup["body"]["password"] == MASK and signup["body"]["card_number"] == MASK
    assert signup["body"]["email"] == "j***@example.com" and signup["body"]["name"] == "Jane"
    failed = next(e for e in lines if e["event"] == "payment.failed")
    assert "[CARD ****4444]" in failed["exception"] and "ValueError" in failed["exception"]
    sdk_line = next(e for e in lines if e["logger"] == "payments.sdk")
    assert sdk_line["event"].startswith("charging card [CARD ****1111] for j***@example.com")
    auth = next(e for e in lines if e["event"] == "auth.checked")
    assert auth["headers"]["authorization"] == MASK and auth["headers"]["cookie"] == MASK
    assert auth["headers"]["host"] == "testserver"


def test_patterns_and_look_alikes():
    assert redact_text("order 1234567890123456 shipped") == "order 1234567890123456 shipped"  # fails Luhn
    assert redact_text("card 4111-1111-1111-1111") == "card [CARD ****1111]"
    assert redact_text("Bearer abcdefgh12345678") == f"Bearer {MASK}"
    assert redact_text("https://bob:hunter2@example.com/x") == f"https://{MASK}@example.com/x"
    assert redact_text("/cb?code=abc123&state=xyz") == f"/cb?code={MASK}&state=xyz"
    assert redact_text("2026-12-19T10:00:00.123Z") == "2026-12-19T10:00:00.123Z"
    trace = "4bf92f3577b34da6a3ce929d0e0e4736"
    assert redact_event(None, None, {"trace_id": "4111111111111111", "x": trace}) == {"trace_id": "4111111111111111", "x": trace}
    assert redact_value(4111111111111111) == "[CARD ****1111]" and redact_value(1234567890123) == 1234567890123
    assert redact_value(("a@b.example.com", None, True, 1.5)) == ["a***@b.example.com", None, True, 1.5]
    assert redact_value({"API-Key": "k", "nested": {"Password": "p"}}) == {"API-Key": MASK, "nested": {"Password": MASK}}
    assert redact_value({"X-Api-Key": "k-123"}) == {"X-Api-Key": MASK}
    assert luhn_ok("79927398713") and not luhn_ok("79927398710")


@pytest.mark.parametrize("text,expected", [
    ("redis://:s3cret@cache:6379/0", f"redis://{MASK}@cache:6379/0"),  # Redis and AMQP URLs often have no user name
    ("db_url_postgresql://orders:dbpw@db/x", f"db_url_postgresql://{MASK}@db/x"),
    ("export jane@example.com_x.csv", "export j***@example.com_x.csv"),
    ("jane@example.com1", "j***@example.com1"),
    ("jane@example.com\u00e9", "j***@example.com\u00e9"),
    ("session_eyJhbGciOiJI.eyJzdWIiOiJ1.c2ln", "session_[REDACTED_JWT]"),
])
def test_a_value_glued_to_other_text_is_masked_too(text, expected):
    assert redact_text(text) == expected


@pytest.mark.parametrize("text,expected", [
    ("jos\u00e9@example.com", "j***@example.com"),  # letters outside ASCII are ordinary in names
    ("\u5f20\u4f1f@example.com", "\u5f20***@example.com"), ("jose\u0301@example.com", "j***@example.com"),
    ("jane@ex\u00e4mple.de", "j***@ex\u00e4mple.de"), ("jane@\u4f8b\u5b50.\u4e2d\u56fd", "j***@\u4f8b\u5b50.\u4e2d\u56fd"),
    ("GET /search?email=jane.doe%40example.com&page=2", "GET /search?email=j***%40example.com&page=2"),  # how clients send it
    ("?to=a%40b.com%2Cjane%40c.com", "?to=a***%40c.com"),
    ("clone https://ghp_a1b2c3@github.com/o/r.git", f"clone https://{MASK}@github.com/o/r.git"),  # a token, no password
    ("POST /token?client_secret=abc&refresh_token=def", f"POST /token?client_secret={MASK}&refresh_token={MASK}"),
])
def test_other_ways_to_write_a_value_are_masked_too(text, expected):
    assert redact_text(text) == expected


@pytest.mark.parametrize("text,expected", [
    ("4111 1111 1111 1111 12/27", "[CARD ****1111] 12/27"),  # card and expiry: together 18 digits that fail Luhn
    ("4111111111111111 3 times", "[CARD ****1111] 3 times"),  # together 17 digits that happen to pass it
    ("2026 4111 1111 1111 1111 123", "2026 [CARD ****1111] 123"), ("7 5555555555554444 8 4111-1111-1111-1111",
                                                                 "7 [CARD ****4444] 8 [CARD ****1111]"),
    ("3782 822463 10005 0", "[CARD ****0005] 0"), ("4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1", "[CARD ****1111]"),
    ("1234567890123456 12/27", "1234567890123456 12/27"),
    ("\u5361\u53f74111111111111111", "\u5361\u53f7[CARD ****1111]"),  # no space between words, and still not an id
    ("4111 1111 1111 1111 12a", "[CARD ****1111] 12a"), ("order-4111111111111111", "order-4111111111111111"), ("2026-12-19 10 20 30 40 50 60", "2026-12-19 10 20 30 40 50 60"),
])
def test_a_number_next_to_a_card_does_not_hide_it(text, expected):
    assert redact_text(text) == expected


@pytest.mark.parametrize("text", [
    "http://localhost:3000/a@b", "https://example.com:443 for team@", "http://[::1]:8080/x", "a://b", "://:@x",
    "2026-12-19T10:00:00Z user@host", "install left-pad@1.3.0", "image@sha256:4bf92f35", "@dataclass(frozen=True)",
    "KeyJournal.append.eyJ", "ratio 3:1 @ 10:30", "a_b.com1", "std::vector<int> x@y",
])
def test_ordinary_text_with_the_same_characters_stays(text):
    assert redact_text(text) == text


def test_overhead_is_small():
    event = {"event": "signup.received", "body": {"name": "Jane", "email": "jane@example.com", "password": "x",
                                                  "card_number": "4111 1111 1111 1111"}, "status": 201}
    n = 2_000
    start = time.perf_counter()
    for _ in range(n):
        redact_event(None, None, event)
    per_line_us = (time.perf_counter() - start) / n * 1e6
    assert per_line_us < 500  # about 7 us on a workstation; generous for shared CI runners


def grow(piece: str, n: int) -> str:
    return (piece * (n // len(piece) + 1))[:n]


CRAFTED = {  # repeated pieces that make a backtracking pattern start again at every one of them
    "e-mail: dotted text without an @": "a.",
    "e-mail: one address inside the next": "a@a.",
    "e-mail: an encoded @ again and again": "a%40a.",
    "JWT: many first segments": "eyJaaaaa-",
    "JWT: segments without a third one": "eyJaaaaa.",
    "bearer: the word again and again": "bearer ",
    "URL: many schemes": "a://a:",
    "query: many parameters": "?code=",
}


@pytest.mark.parametrize("piece", CRAFTED.values(), ids=CRAFTED.keys())
def test_crafted_text_costs_about_as_much_as_ordinary_text(piece):
    """A pattern that starts again at every piece needs hundreds of times as long as for ordinary text."""
    n = 32_000
    best = {"crafted": float("inf"), "ordinary": float("inf")}
    for _ in range(3):
        for kind, text in (("crafted", grow(piece, n)), ("ordinary", grow("order o-17 shipped to Berlin, ", n))):
            start = time.perf_counter()
            redact_text(text)
            best[kind] = min(best[kind], time.perf_counter() - start)
    assert best["crafted"] < 15 * best["ordinary"], best


@pytest.mark.parametrize("piece", ["1 1-", "1234 "])
def test_the_cost_of_the_card_rule_grows_with_the_length_and_not_with_its_square(piece):
    """It tries each group of digits with the four after it, which costs more than reading past ordinary words: compare it
    with itself. 32 times the text takes about 33 times as long; a rule that tried every later group would take 1,000."""
    def cost(length):
        text, best = (piece * length)[:length], float("inf")
        for _ in range(5):
            start = time.perf_counter()
            redact_text(text)
            best = min(best, time.perf_counter() - start)
        return best

    assert cost(32_000) < 320 * cost(1_000)


@pytest.mark.parametrize("n", [1, 64, 65, 255, 10_000])
def test_no_length_hides_a_value_from_the_patterns(n):
    """A length limit would also stop the slow matching, and would let every longer value through."""
    local, segment = "Q" * n, "Q" * (n + 5)
    assert redact_text(f"to z{local}@example.com") == "to z***@example.com"
    assert redact_text(f"jwt eyJ{segment}.eyJ{segment}.{local}") == "jwt [REDACTED_JWT]"
    assert redact_text(f"{'x' * n}://{local}:{local}@db/orders") == f"{'x' * n}://{MASK}@db/orders"
    assert redact_text(f"Bearer {local}QQQQQQQQ") == f"Bearer {MASK}"


# The three patterns written the slow and obvious way: the reference for "still masked". E-mail and URL are the versions
# from before they were made linear; the JWT one had a word boundary in front, which session_eyJ... does not have.
OLD_JWT = re.compile(r"()eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
OLD_URL = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s:/@]+:[^\s@/]+@")
OLD_EMAIL = re.compile(r"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")


def masked(pattern: re.Pattern, text: str) -> set[int]:
    """The positions of ``text`` that ``pattern`` hides: from the kept start (group 1) to the kept domain (OLD_EMAIL's group 2)."""
    return {i for m in pattern.finditer(text) for i in range(m.end(1), m.start(2) if pattern is OLD_EMAIL else m.end())}


PIECES = ["a", "Z", "7", ".", "-", "_", "+", "%", "%40", "@", "@", ":", "://", "/", " ", "\u00e9", "x", "jane.doe", "example.com",
          ".com", "a@b.co", "eyJ", "eyJabcde", ".eyJabcde", ".sig", "https://", "u:pw@"]


def test_everything_the_backtracking_patterns_masked_is_still_masked():
    rng = random.Random(20261227)
    hits = {"JWT": 0, "URL": 0, "EMAIL": 0}
    for _ in range(30_000):
        text = "".join(rng.choices(PIECES, k=rng.randint(2, 14)))
        for name, old, new in (("JWT", OLD_JWT, JWT), ("URL", OLD_URL, URL_CREDENTIALS), ("EMAIL", OLD_EMAIL, EMAIL)):
            before, now = masked(old, text), masked(new, text)
            hits[name] += bool(before)
            assert before == now if name == "JWT" else before <= now, (name, text)
    assert min(hits.values()) > 100, hits  # the generator does produce all three kinds


def test_no_neighbour_hides_a_value():
    """Whatever stands directly before and after them, an address and a URL password do not survive."""
    rng = random.Random(20261227)
    for _ in range(20_000):
        before, after = ("".join(rng.choices(PIECES, k=rng.randint(0, 4))) for _ in range(2))
        for value in ("SeCrEt@example.com", "redis://:SeCrEt@cache", "amqp://orders:SeCrEt@mq"):
            assert "SeCrEt" not in redact_text(before + value + after), before + value + after


def test_addresses_written_back_to_back_are_all_masked():
    assert redact_text("a@b.com.x@c.com") == "a***@b***@c.com"  # the first domain is the second address's name
    assert redact_text("token-eyJabcde.eyJabcde.sig") == "token-[REDACTED_JWT]"
    assert redact_text("-jane@example.com") == "-***@example.com"


def test_health_and_module_configuration(monkeypatch, tmp_path):
    import importlib

    import logs_redaction.app as module

    monkeypatch.setenv("LOG_FILE", str(tmp_path / "a.log"))
    monkeypatch.setenv("REDACT", "0")
    module = importlib.reload(module)
    assert TestClient(module.app).get("/healthz").json() == {"status": "ok"}
    assert TestClient(module.app).get("/search", params={"email": "a@example.com"}).json() == {"results": 0}
    structlog.reset_defaults()
