"""The SSRF guard: parse, allow-list the host, resolve once, refuse non-public addresses, pin the IP.

Author: Animesh Kumar Dubey

Rules, each one closing a bypass the tests show:

* scheme ``http``/``https`` only, no user info (``http://cdn@169.254.169.254``), allowed ports only;
* the host must be on an allow-list, compared after lower-casing and dropping a trailing dot;
* **every** address the name resolves to must be public (one private A record is enough to stop);
  IPv4-mapped IPv6 (``::ffff:127.0.0.1``) is unwrapped first; ``ipaddress.is_global`` rejects
  loopback, RFC 1918, link-local (cloud metadata at 169.254.169.254), CGNAT, ULA and the rest;
* the connection goes to the **IP we checked** (pinning), so a second DNS answer cannot change it
  (DNS rebinding); the original host name travels in the ``Host`` header (and SNI for https);
* redirects are followed by hand, every hop re-validated; at most ``max_redirects``;
* timeouts and a response size cap, so the endpoint is not a slow-loris or a download proxy.

``lab_public_nets`` exists only so the integration test can treat 127.0.0.2 as "the internet".
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx

Resolver = Callable[[str], list[str]]


class Blocked(Exception):
    pass


def system_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return list(dict.fromkeys(info[4][0] for info in infos))


def lab_resolver(overrides: dict[str, str], fallback: Resolver = system_resolver) -> Resolver:
    """Like /etc/hosts: fixed answers for lab names, the system resolver for everything else."""
    def resolve(host: str) -> list[str]:
        return [overrides[host]] if host in overrides else fallback(host)
    return resolve


def address_problem(ip_text: str, lab_public: tuple[ipaddress._BaseNetwork, ...] = ()) -> str | None:
    """None if the address is public, otherwise why it is not."""
    ip = ipaddress.ip_address(ip_text.split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if any(ip in net for net in lab_public):
        return None
    for name in ("is_loopback", "is_link_local", "is_private", "is_multicast", "is_unspecified", "is_reserved"):
        if getattr(ip, name):
            return f"{ip} is {name[3:].replace('_', '-')}"
    if not ip.is_global:
        return f"{ip} is not globally routable"
    return None


@dataclass(frozen=True)
class Policy:
    allowed_hosts: frozenset[str]
    allowed_ports: frozenset[int] = frozenset({80, 443})
    schemes: frozenset[str] = frozenset({"http", "https"})
    lab_public_nets: tuple = ()
    max_redirects: int = 3
    max_bytes: int = 64 * 1024
    timeout: float = 3.0


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int
    path: str
    ip: str


def validate(url: str, policy: Policy, resolver: Resolver) -> Target:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in policy.schemes:
        raise Blocked(f"scheme {scheme!r} not allowed")
    if parts.username is not None or parts.password is not None:
        raise Blocked("user info in URL not allowed")
    host = (parts.hostname or "").rstrip(".")
    if host not in policy.allowed_hosts:
        raise Blocked(f"host {host!r} not on the allow-list")
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as e:
        raise Blocked("bad port") from e
    if port not in policy.allowed_ports:
        raise Blocked(f"port {port} not allowed")
    try:
        addresses = resolver(host)
    except OSError as e:
        raise Blocked(f"cannot resolve {host}") from e
    if not addresses:
        raise Blocked(f"no address for {host}")
    for ip in addresses:
        problem = address_problem(ip, policy.lab_public_nets)
        if problem:
            raise Blocked(f"{host} resolves to a non-public address: {problem}")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return Target(scheme, host, port, path, addresses[0])


@dataclass
class Result:
    status: int
    body: bytes
    hops: list[str] = field(default_factory=list)


def fetch_fixed(url: str, policy: Policy, resolver: Resolver, transport: httpx.BaseTransport | None = None) -> Result:
    hops: list[str] = []
    with httpx.Client(transport=transport, follow_redirects=False, timeout=policy.timeout, trust_env=False) as client:
        for _ in range(policy.max_redirects + 1):
            t = validate(url, policy, resolver)
            hops.append(f"{t.host} -> {t.ip}")
            ip_host = f"[{t.ip}]" if ":" in t.ip else t.ip
            default = (t.scheme == "http" and t.port == 80) or (t.scheme == "https" and t.port == 443)
            host_header = t.host if default else f"{t.host}:{t.port}"
            ext = {"sni_hostname": t.host} if t.scheme == "https" else {}
            with client.stream("GET", f"{t.scheme}://{ip_host}:{t.port}{t.path}", headers={"Host": host_header},
                               extensions=ext) as resp:
                if resp.is_redirect:
                    url = urljoin(url, resp.headers["location"])
                    continue
                body = b""
                for chunk in resp.iter_bytes():
                    body += chunk
                    if len(body) > policy.max_bytes:
                        raise Blocked(f"response larger than {policy.max_bytes} bytes")
                return Result(resp.status_code, body, hops)
    raise Blocked(f"more than {policy.max_redirects} redirects")


def check_then_fetch(url: str, policy: Policy, resolver: Resolver, transport: httpx.BaseTransport | None = None) -> Result:
    """VULNERABLE to DNS rebinding: validates, then lets the HTTP client resolve the name again.

    The second ``resolver(host)`` call stands for the HTTP library's own DNS lookup; an attacker's
    DNS server answers it differently (TTL 0) from the first one.
    """
    t = validate(url, policy, resolver)
    second = resolver(t.host)[0]
    with httpx.Client(transport=transport, follow_redirects=False, timeout=policy.timeout, trust_env=False) as client:
        resp = client.get(f"{t.scheme}://{second}:{t.port}{t.path}", headers={"Host": t.host})
        return Result(resp.status_code, resp.content, [f"{t.host} -> {t.ip} (checked)", f"{t.host} -> {second} (used)"])
