"""Mask personal data and secrets in log events before they leave the process.

Author: Animesh Kumar Dubey

Two kinds of rule, applied to every value of every event, nested dicts and lists included:

* **by key**: the value of a field whose name says it is secret (``password``, ``authorization``,
  ``api_key``, ``set-cookie``, ``card_number``, ...) is replaced entirely;
* **by pattern**: inside any string (the message, a field, a traceback, a uvicorn access line) e-mail
  addresses, payment card numbers that pass the Luhn check, JWTs, bearer tokens, credentials in URLs and
  secret-looking query parameters are masked.

What is kept is chosen so the line is still useful: an e-mail keeps its first letter and domain
(``j***@example.com``), a card its last four digits. Objects that are not JSON types are turned into strings
first, so a ``repr`` that contains an e-mail is scanned too.

Every pattern reads a text once, whatever is in it: log lines carry text that callers chose, and a pattern that
retries from every word boundary turns a long crafted value into seconds of CPU inside the request. There are no
length limits in the patterns, because a value longer than the limit would reach the log. For the same reason an
e-mail, a JWT or a URL needs no word boundary (``\\b``) at its edge: ``jane@example.com_x`` has none. An address may
have letters outside ASCII, and a query string carries its ``@`` as ``%40``.
"""

from __future__ import annotations

import re
from typing import Any

MASK = "[REDACTED]"

SECRET_KEYS = re.compile(
    r"^(password|passwd|pwd|secret|client_secret|token|access_token|refresh_token|id_token|(x-)?api[_-]?key|"
    r"authorization|proxy-authorization|cookie|set-cookie|session|ssn|card_?number|cvv|cvc|pin)$",
    re.IGNORECASE,
)
# Tried once per run of address characters (the lookbehind), not at every word boundary inside it. The domain is only
# looked at, not consumed: in a@b.com.x@c.com it is also the start of the next address.
EMAIL = re.compile(r"(?<![A-Za-z0-9._%+\u0080-\U0010ffff-])([A-Za-z0-9._%+\u0080-\U0010ffff-])"
                   r"[A-Za-z0-9._%+\u0080-\U0010ffff-]*(@|%40)"
                   r"(?=[A-Za-z0-9.\u0080-\U0010ffff-]+\.[A-Za-z\u0080-\U0010ffff]{2,})")
# 13 or more digits in groups of their own, not inside an id. _ID instead of \w, which in Python is every letter: in
# "卡号4111 ..." the card would count as part of the word in front of it.
_ID = "[A-Za-z0-9_-]"
DIGITS = re.compile(rf"(?<!{_ID})(?=\d(?:[ -]?\d){{12}})\d++(?:-\d++)*+(?!{_ID})(?: \d++(?:-\d++)*+(?!{_ID}))*+")
SAFE_KEYS = {"trace_id", "span_id", "request_id", "timestamp"}  # ids we generate: never masked, never scanned
# (?>...) is an atomic group: it stops at the first eyJ of a run and never goes back to try a later one. A later start
# would need the same text after it, so it could not match either.
JWT = re.compile(r"(?<![A-Za-z0-9_-])(?>([A-Za-z0-9_-]*?)eyJ)[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
BEARER = re.compile(r"(?i)(?<![A-Za-z0-9_])(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
# The user name may be empty (redis://:password@host), and a token may stand alone (https://<token>@github.com).
URL_CREDENTIALS = re.compile(r"(://)(?:[^\s:/@]*:[^\s@/]+|[^\s:/?#@]+)@")
QUERY_SECRET = re.compile(
    r"(?i)([?&](?:password|passwd|pwd|token|access_token|refresh_token|id_token|api_key|apikey|secret|client_secret|"
    r"session|code)=)[^&\s\"']+"
)


def luhn_ok(digits: str) -> bool:
    total, double = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if double:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        double = not double
    return total % 10 == 0


def _cards(match: re.Match) -> str:
    """Mask the card numbers in a run of digits: ``4111 1111 1111 1111 12/27`` is a card and a month.

    A card is one to five groups. From each group on, the best Luhn-valid number is taken: 16 digits before 15
    before any other length, because one number in ten passes the check by chance.
    """
    groups = match.group(0).split(" ")
    out, hidden = [], 0  # groups before index ``hidden`` belong to a card already
    for i, group in enumerate(groups):
        best, end, digits = (), 0, ""
        for j in range(i, min(i + 5, len(groups))):
            digits += groups[j].replace("-", "")
            if len(digits) > 19:
                break
            rank = (len(digits) == 16, len(digits) == 15, len(digits))
            if len(digits) >= 13 and rank > best and luhn_ok(digits):
                best, end, last4 = rank, j + 1, digits[-4:]
        if end and i >= hidden:
            out.append(f"[CARD ****{last4}]")
        hidden = max(hidden, end)
        if i >= hidden:
            out.append(group)  # an order number or a timestamp, not a card
    digits = match.group(0).replace(" ", "").replace("-", "")
    if not hidden and len(digits) <= 19 and luhn_ok(digits):  # written digit by digit
        return f"[CARD ****{digits[-4:]}]"
    return " ".join(out)


def redact_text(text: str) -> str:
    text = JWT.sub(lambda m: f"{m.group(1)}[REDACTED_JWT]", text)
    text = BEARER.sub(lambda m: f"{m.group(1)} {MASK}", text)
    text = URL_CREDENTIALS.sub(lambda m: f"{m.group(1)}{MASK}@", text)
    text = QUERY_SECRET.sub(lambda m: f"{m.group(1)}{MASK}", text)
    text = EMAIL.sub(lambda m: f"{m.group(1)}***{m.group(2)}", text)
    return DIGITS.sub(_cards, text)


def redact_value(value: Any, key: str | None = None) -> Any:
    if key is not None and SECRET_KEYS.match(key):
        return MASK
    if key in SAFE_KEYS:
        return value
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: redact_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [redact_value(v) for v in value]
    if isinstance(value, int) and not isinstance(value, bool) and len(str(abs(value))) >= 13 and luhn_ok(str(abs(value))):
        return f"[CARD ****{str(value)[-4:]}]"  # a card number logged as a number
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact_text(str(value))  # dataclasses, models, exceptions: scan what repr/str would print


def redact_event(_logger, _method, event: dict) -> dict:
    """structlog processor; put it after ``format_exc_info`` so tracebacks are scanned too."""
    return {k: redact_value(v, k) for k, v in event.items()}
