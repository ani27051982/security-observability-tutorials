"""Where to trust incoming context, and what to send to whom.

Author: Animesh Kumar Dubey

Context headers are client input. A public client can send:

* ``baggage: app.tenant.id=acme`` -- if any service reads tenant, user or role from baggage, the
  client chooses it (the services behind the edge trust each other, so nobody re-checks);
* ``traceparent: 00-<a trace id it knows>-...-01`` -- it can attach its spans to someone else's
  trace, choose ids that collide, and set the sampled flag on every request so a ParentBased
  sampler keeps 100% of its traffic (your tracing bill, its choice).

At the edge (``trusted=False``) start a new trace, keep the caller's trace as a *link* so a partner
can still correlate, and drop the baggage; set baggage yourself from what you authenticated. Inside
the mesh (``trusted=True``) continue the trace.

On the way out, send baggage only to your own services: a third-party API has no business seeing
tenant ids or feature flags.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.trace import Link

from .carriers import HTTP_GET, PROPAGATOR, TRACE_ONLY

INTERNAL_SUFFIXES = (".internal", ".svc.cluster.local")
INTERNAL_HOSTS = ("127.0.0.1", "localhost", "payments")


def inbound_context(headers, trusted: bool) -> tuple[Context, list[Link]]:
    """The parent context for a server span, and the links to put on it."""
    if trusted:
        return PROPAGATOR.extract(headers, getter=HTTP_GET), []
    remote = trace.get_current_span(TRACE_ONLY.extract(headers, getter=HTTP_GET)).get_span_context()
    links = [Link(remote, {"app.link.reason": "untrusted-inbound"})] if remote.is_valid else []
    return Context(), links


def is_internal(url: str) -> bool:
    host = urlsplit(url).hostname or ""
    return host in INTERNAL_HOSTS or host.endswith(INTERNAL_SUFFIXES)


def outbound_headers(url: str, context: Context | None = None) -> dict[str, str]:
    """traceparent for everyone, baggage only for internal hosts."""
    headers: dict[str, str] = {}
    (PROPAGATOR if is_internal(url) else TRACE_ONLY).inject(headers, context=context)
    return headers
