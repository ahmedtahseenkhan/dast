"""CNAME resolution for checks that need to know what a host points at.

A subdomain takeover is a DNS fact: ``shop.example.com`` still has a CNAME to
``example.myshopify.com`` after the shop was closed. The provider's "nothing here"
page is how it looks from outside, but its words ("No such app", "Repository not
found") are also ordinary text an application can show. The CNAME is what ties the
page to the provider.

As in :mod:`recon.email_security`, "no record" and "no answer" are kept apart:
``[]`` means the name has no CNAME (it resolves directly, or does not exist), and
``None`` means the lookup failed and nothing is known.
"""

from __future__ import annotations

#: CNAME hops followed. Real chains are one or two long; this bounds a loop.
_MAX_HOPS = 5


async def resolve_cname_chain(host: str, *, timeout: float = 5.0) -> list[str] | None:
    """The CNAME targets ``host`` points through, lower-case, without the trailing dot.
    ``[]`` when ``host`` has no CNAME, ``None`` when a lookup failed. Never raises."""
    try:
        import dns.asyncresolver  # lazy: soft dependency
        import dns.resolver
    except ImportError:
        return None
    try:
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = timeout
    except Exception:  # noqa: BLE001 — no resolver configuration on this host
        return None
    chain: list[str] = []
    name = host.rstrip(".").lower()
    for _ in range(_MAX_HOPS):
        try:
            answer = await resolver.resolve(name, "CNAME")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return chain  # the end of the chain: no (further) CNAME
        except Exception:  # noqa: BLE001 — timeout, SERVFAIL: unknown
            return None if not chain else chain
        target = str(next(iter(answer)).target).rstrip(".").lower()
        if not target or target in chain:
            return chain
        chain.append(target)
        name = target
    return chain


__all__ = ["resolve_cname_chain"]
