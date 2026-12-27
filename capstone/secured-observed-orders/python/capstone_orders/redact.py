"""PII and secret redaction for log fields: by key name, then by value pattern.

Author: Animesh Kumar Dubey

The Java version (``Redactor.java``) applies the same rules; a test feeds both the same cases.
Redaction happens in the log formatter, so a developer who logs a whole request body by
mistake still does not leak a password or a card number.

The formatter runs inside the request, on text the caller chose, so each pattern reads a text once. EMAIL takes a whole
run of address characters at a time and redacts it when a domain follows; JWT looks for the first ``eyJ`` of a run and
never goes back for a later one. Starting again at every word boundary cost 0.8 s for 32,000 characters of ``a.a.a.``.
An address may have letters outside ASCII, and a query string carries its ``@`` as ``%40``.
"""

from __future__ import annotations

import re
from typing import Any

SECRET_KEYS = re.compile(r"pass(word|wd)?|secret|token|authorization|cookie|api[_-]?key|card|cvv|ssn", re.I)
JWT = re.compile(r"(?<![A-Za-z0-9_-])(?>[A-Za-z0-9_-]*?(?<![A-Za-z0-9])(?=eyJ))"
                 r"(?P<secret>eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*)")
BEARER = re.compile(r"(?<![A-Za-z0-9_])(Bearer)\s+\S+", re.I)
_LOCAL = r"[A-Za-z0-9._%+\u0080-\U0010ffff-]"
_DOMAIN = r"[A-Za-z0-9.\u0080-\U0010ffff-]+\.[A-Za-z\u0080-\U0010ffff]{2,}"
EMAIL = re.compile(f"(?P<secret>{_LOCAL}++@{_DOMAIN}|{_LOCAL}*?%40{_DOMAIN})|{_LOCAL}++")
# Groups of digits, 13 or more in all. Not \b: Python counts the letters of every alphabet as word characters, so there
# is no boundary between the letters and the card in "卡号4111 ...".
DIGITS = re.compile(r"(?<![A-Za-z0-9_])(?=\d(?:[ -]?\d){12})\d++(?![A-Za-z0-9_])(?:[ -]\d++(?![A-Za-z0-9_]))*+")


def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _rank(digits: str) -> int:
    """How much a number looks like a card: 16 digits before 15 before any other length from 13 to 19."""
    n = len(digits)
    return {16: 100, 15: 99}.get(n, n) if 13 <= n <= 19 else 0


def _cards(m: re.Match) -> str:
    """Mask each card in a run of digits. A card is one to five groups: ``4111 1111 1111 1111 12/27`` is a card and a
    month, and as one number they would fail the Luhn check."""
    parts = re.split(r"([ -])", m.group(0))  # groups at the even places, separators between them
    out, hidden = "", 0  # the parts before index ``hidden`` belong to a card already
    for i in range(0, len(parts), 2):
        digits, best, end = "", "", 0
        window = parts[i:i + 10:2]  # one to five groups; most runs are too short to hold a card
        for j in range(i, i + 2 * len(window), 2) if len("".join(window)) >= 13 else ():
            digits += parts[j]
            if _rank(digits) > _rank(best) and luhn_ok(digits):
                best, end = digits, j + 1
        if i >= hidden:
            out += (parts[i - 1] if i else "") + ("[CARD]" if end else parts[i])
        hidden = max(hidden, end)
    digits = "".join(parts[::2])
    return "[CARD]" if not hidden and _rank(digits) and luhn_ok(digits) else out  # the first: written digit by digit


def _mask(label: str):
    """Replaces the group ``secret`` and puts back what the pattern only read past."""
    return lambda m: m[0] if m["secret"] is None else m[0][:m.start("secret") - m.start()] + label


def redact_text(s: str) -> str:
    s = JWT.sub(_mask("[JWT]"), s)
    s = BEARER.sub(r"\1 [REDACTED]", s)
    s = EMAIL.sub(_mask("[EMAIL]"), s) if "@" in s or "%40" in s else s
    return DIGITS.sub(_cards, s)


def redact(value: Any, key: str = "") -> Any:
    """Redact a log field (recursively for dicts and lists)."""
    if key and SECRET_KEYS.search(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {k: redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value
