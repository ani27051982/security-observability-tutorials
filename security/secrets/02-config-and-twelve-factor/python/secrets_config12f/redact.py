"""A logging filter that removes secret values from every log record before any handler sees it.

Author: Animesh Kumar Dubey

``SecretStr`` protects a value until someone calls ``get_secret_value()`` and passes the string on:
into a connection URL, an exception message, an f-string in a debug log. The filter is the second
line of defence: it formats the record once and replaces every known secret value (and anything that
looks like ``password=...`` or a bearer token) with ``[REDACTED]``.

Where the filter hangs matters. A filter on the root logger is skipped by records from child loggers,
and one on root's handlers does nothing under uvicorn, which gives root no handler and its own loggers
their own. So the process-wide install filters each record as it is made, before any logger sees it.
"""

from __future__ import annotations

import logging
import re
import traceback
from typing import Iterable

MASK = "[REDACTED]"
# Where a URL may hold a secret. The last group tells whether an @ ends it: looking for the @ with (?=@) instead
# would scan a long line again from every "://".
URLS = [
    re.compile(r"(://[^:/\s]*:)([^@\s]+)(@?)"),  # user:password@host and :password@host
    re.compile(r"(://)([^:/?#@\s]+)(@?)"),  # token@host: a user name alone may be the secret
]
PATTERNS = [
    re.compile(r"(?i)(?<![A-Za-z0-9_])(Bearer\s+)()([A-Za-z0-9._~+/-]+=*)"),  # not \b: it counts every alphabet
    # ORDERS_DB_PASSWORD=x, api_key: x, password="x y" and "password": "x"; a quoted value goes as a whole
    re.compile(r"(?i)((?:password|passwd|pwd|secret|api[_-]?key|token)[\"']?)(\s*[=:]\s*)"
               r"(\"(?s:.*?)(?:(?<!\\)\"|$)|'(?s:.*?)(?:(?<!\\)'|$)|[^\s,;&'\"]+)"),
]


def redact(text: str, values: Iterable[str]) -> str:
    for v in sorted({v for v in values if v and len(v) >= 4}, key=len, reverse=True):
        text = text.replace(v, MASK)
    for rx in URLS:
        text = rx.sub(lambda m: m.group(1) + MASK + "@" if m.group(3) else m.group(), text)
    for rx in PATTERNS:
        text = rx.sub(lambda m: m.group(1) + m.group(2) + MASK, text)
    return text


class RedactingFilter(logging.Filter):
    def __init__(self, values: Iterable[str] = ()):
        super().__init__()
        self.values = list(values)

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):  # one by one: uvicorn's access formatter unpacks them again
            record.args = tuple(redact(a, self.values) if isinstance(a, str) else a for a in record.args)
        try:
            message = record.getMessage()
        except (TypeError, ValueError):  # arguments that do not fit the format: logging reports it later
            record.msg = redact(str(record.msg), self.values)
            return True
        if record.name == "uvicorn.access":  # its formatter reads the arguments only, and fails without them
            return True
        if record.exc_info:
            message += "\n" + "".join(traceback.format_exception(*record.exc_info)).rstrip()
        clean = redact(message, self.values)
        if record.exc_info or clean != message:
            record.msg, record.args, record.exc_info = clean, None, None
        record.exc_text = None
        return True


def install(values: Iterable[str], logger: logging.Logger | None = None) -> RedactingFilter:
    """Redact every record this process logs, or, given a ``logger``, only what that logger prints."""
    f = RedactingFilter(values)
    if logger is not None:
        for h in logger.handlers:
            h.addFilter(f)
        logger.addFilter(f)
        return f
    current = logging.getLogRecordFactory()
    make = getattr(current, "redacts", current)  # installed before: replace that filter, do not stack on it

    def factory(*args, **kwargs) -> logging.LogRecord:
        record = make(*args, **kwargs)
        f.filter(record)
        return record

    factory.redacts = make
    logging.setLogRecordFactory(factory)
    return f
