"""A logging filter that removes secret values from every log record before any handler sees it.

Author: Animesh Kumar Dubey

``SecretStr`` protects a value until someone calls ``get_secret_value()`` and passes the string on:
into a connection URL, an exception message, an f-string in a debug log. The filter is the second
line of defence: it formats the record once, replaces every known secret value (and anything that
looks like ``password=...`` or a bearer token) with ``[REDACTED]``, and freezes the result.
"""

from __future__ import annotations

import logging
import re
import traceback
from typing import Iterable

MASK = "[REDACTED]"
PATTERNS = [
    re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|token)(\s*[=:]\s*)([^\s,;&'\"]+)"),
    re.compile(r"(?i)\b(Bearer\s+)()([A-Za-z0-9._~+/-]+=*)"),
    re.compile(r"(?i)(://[^:/\s]+:)()([^@\s]+)(?=@)"),  # user:password@host in URLs
]


def redact(text: str, values: Iterable[str]) -> str:
    for v in sorted({v for v in values if v and len(v) >= 4}, key=len, reverse=True):
        text = text.replace(v, MASK)
    for rx in PATTERNS:
        text = rx.sub(lambda m: m.group(1) + m.group(2) + MASK, text)
    return text


class RedactingFilter(logging.Filter):
    def __init__(self, values: Iterable[str] = ()):
        super().__init__()
        self.values = list(values)

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        if record.exc_info:
            message += "\n" + "".join(traceback.format_exception(*record.exc_info)).rstrip()
            record.exc_info = None
        record.msg, record.args = redact(message, self.values), None
        record.exc_text = None
        return True


def install(values: Iterable[str], logger: logging.Logger | None = None) -> RedactingFilter:
    """Attach the filter to every handler of ``logger`` (root by default) so no path skips it."""
    logger = logger or logging.getLogger()
    f = RedactingFilter(values)
    for h in logger.handlers:
        h.addFilter(f)
    logger.addFilter(f)
    return f
