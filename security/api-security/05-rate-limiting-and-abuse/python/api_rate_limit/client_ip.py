"""Which IP is the client? Only as many X-Forwarded-For entries as you have trusted proxies.

Author: Animesh Kumar Dubey

Each proxy *appends* the address it received the request from. The left of the list is whatever
the client wrote, so it is attacker-controlled. With N trusted proxies in front of the app, the
client is the N-th entry from the right; a request that did not come through a trusted proxy is
keyed by its own peer address. An entry that is not an IP address (``unknown``, ``ip:port``) is not used
as a key: with a port in it, every new connection would get a fresh bucket.
"""

from __future__ import annotations

import ipaddress


def leftmost_xff(peer: str, xff: str | None) -> str:
    """VULNERABLE: the attacker writes ``X-Forwarded-For: 1.2.3.<n>`` and gets a fresh bucket each time."""
    if xff:
        return xff.split(",")[0].strip()
    return peer


def trusted_client_ip(peer: str, xff: str | None, trusted_proxies: tuple[str, ...], hops: int = 1) -> str:
    """FIXED: walk from the right, past ``hops`` trusted proxies; never believe the client's own entries."""
    nets = [ipaddress.ip_network(p) for p in trusted_proxies]

    def trusted(ip: str) -> bool:
        return is_ip(ip) and any(unmapped(ip) in n for n in nets)

    if not trusted(peer) or not xff:
        return peer
    chain = [p.strip() for p in xff.split(",") if p.strip()]
    # chain[-1] was added by the proxy nearest to us (it is the address that proxy saw)
    for _ in range(hops - 1):
        if chain and trusted(chain[-1]):
            chain.pop()
    return chain[-1] if chain and is_ip(chain[-1]) else peer


def is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def unmapped(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """An IPv6 socket that also takes IPv4 reports the peer 10.0.0.1 as ``::ffff:10.0.0.1``: the same address."""
    addr = ipaddress.ip_address(ip)
    return getattr(addr, "ipv4_mapped", None) or addr


def limit_key(ip: str) -> str:
    """An IPv6 customer usually owns a whole /64 (2**64 addresses): the bucket belongs to the network."""
    if not is_ip(ip):
        return ip
    addr = unmapped(ip)
    return str(addr if addr.version == 4 else ipaddress.ip_network((addr, 64), strict=False))
