"""PII and secret redaction for log fields: by key name, then by value pattern.

Author: Animesh Kumar Dubey

The Java version (``Redactor.java``) applies the same rules; a test feeds both the same cases.
Redaction happens in the log formatter, so a developer who logs a whole request body by
mistake still does not leak a password or a card number.
"""

from __future__ import annotations

import re
from typing import Any

SECRET_KEYS = re.compile(r"pass(word|wd)?|secret|token|authorization|cookie|api[_-]?key|card|cvv|ssn", re.I)
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
BEARER = re.compile(r"\b(Bearer)\s+\S+", re.I)
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CARD = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")


def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _card(m: re.Match) -> str:
    digits = re.sub(r"[ -]", "", m.group(0))
    return "[CARD]" if luhn_ok(digits) else m.group(0)


def redact_text(s: str) -> str:
    s = JWT.sub("[JWT]", s)
    s = BEARER.sub(r"\1 [REDACTED]", s)
    s = EMAIL.sub("[EMAIL]", s)
    return CARD.sub(_card, s)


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
