"""Two CORS policies as pure functions: request in, response headers out.

Author: Animesh Kumar Dubey

CORS does not protect the server: it tells the *browser* which other origins may read responses.
The dangerous combination is ``Access-Control-Allow-Origin: <attacker origin>`` together with
``Access-Control-Allow-Credentials: true``: any page the victim visits can call the API with the
victim's cookies and read the answer.

* ``vulnerable``: an origin check by suffix (``evil-example.com`` ends with ``example.com``),
  ``null`` allowed (sandboxed iframes and ``file:`` pages send it), credentials on, every method
  and header allowed, and no ``Vary: Origin`` (a shared cache can serve one origin's grant to
  another);
* ``strict``: exact origins only, ``Vary: Origin`` on every response, preflight limited to the
  methods and headers the API uses, a bounded ``Max-Age``.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Request:
    method: str
    origin: str | None
    request_method: str | None = None     # Access-Control-Request-Method (preflight)
    request_headers: str | None = None    # Access-Control-Request-Headers (preflight)

    @property
    def preflight(self) -> bool:
        return self.method == "OPTIONS" and self.request_method is not None


def suffix_trusted(origin: str, domain: str = "example.com") -> bool:
    """VULNERABLE check: ``https://evil-example.com`` and ``https://example.com.evil.test``? The first passes."""
    return origin == "null" or origin.endswith(domain)


def vulnerable(req: Request) -> dict[str, str]:
    if req.origin is None or not suffix_trusted(req.origin):
        return {}
    headers = {"Access-Control-Allow-Origin": req.origin, "Access-Control-Allow-Credentials": "true"}
    if req.preflight:
        headers["Access-Control-Allow-Methods"] = req.request_method or "*"
        headers["Access-Control-Allow-Headers"] = req.request_headers or "*"
    return headers


@dataclass(frozen=True)
class StrictPolicy:
    origins: frozenset[str] = frozenset({"https://app.example.com"})
    methods: frozenset[str] = frozenset({"GET", "POST", "PATCH"})
    headers: frozenset[str] = frozenset({"authorization", "content-type"})
    max_age: int = 600
    credentials: bool = True
    expose: tuple[str, ...] = field(default=("RateLimit",))


def strict(req: Request, policy: StrictPolicy = StrictPolicy()) -> dict[str, str]:
    out = {"Vary": "Origin"}  # always: the answer depends on Origin, caches must key on it
    if req.origin is None or req.origin not in policy.origins:
        return out
    if req.preflight:
        asked = {h.strip().lower() for h in (req.request_headers or "").split(",") if h.strip()}
        if req.request_method not in policy.methods or not asked <= policy.headers:
            return out  # no CORS headers: the browser refuses the actual request
        out["Access-Control-Allow-Methods"] = ", ".join(sorted(policy.methods))
        out["Access-Control-Allow-Headers"] = ", ".join(sorted(policy.headers))
        out["Access-Control-Max-Age"] = str(policy.max_age)
    else:
        out["Access-Control-Expose-Headers"] = ", ".join(policy.expose)
    out["Access-Control-Allow-Origin"] = req.origin
    if policy.credentials:
        out["Access-Control-Allow-Credentials"] = "true"
    return out
