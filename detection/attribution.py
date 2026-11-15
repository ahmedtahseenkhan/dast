"""Where a finding was observed: at the CDN edge in front of the application, or the
application itself.

Behind a CDN, some checks measure the CDN and not the application. The TLS probe
handshakes with whatever DNS returns, which behind Cloudflare is Cloudflare's edge,
whose default minimum version is TLS 1.0. Smuggling probes test the edge-to-origin
chain, and a poisoned cache is the edge's cache. Reports still titled and targeted
those findings at the application and never named the edge, so "TLS 1.0 supported"
on NexusLine read as the application's misconfiguration when it was the CDN zone
setting, and the origin's own TLS was never tested (audit root cause RC8).

Each finding now carries ``evidence["observed_at"]``:

* ``edge`` — measured where a CDN in front of the host terminates the connection or
  serves the cache: the ids in :data:`AT_TERMINATION`, when the stack detector (or the
  finding's own response headers) found a CDN. ``evidence["edge"]`` names it.
* ``application`` — read from a response the application sent. Responses the edge
  wrote itself (its error pages, challenges, blocks) are already refused as evidence
  by :mod:`detection.responder`, so a response that reached a check is the app's.
* unset — neither applies: DNS and mail records, a sequence of requests with no single
  response (fixation, logout), or a terminating check with no CDN in front.

Only the evidence changes. Title, target and fingerprint stay as they were, so triage
recorded against a finding carries over.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

from scanner.stack import TECHNOLOGIES, StackObserver
from scanner.transport import HttpTransaction

from .engine import Finding

APPLICATION = "application"
EDGE = "edge"

#: Ids measured where the connection or the cache terminates: at the edge whenever a
#: CDN is in front of the host.
AT_TERMINATION = frozenset({
    "tls-configuration",          # the TLS handshake is with the edge
    "tls-untrusted-certificate",  # so is the certificate presented
    "http-request-smuggling",     # the front end's parsing disagrees with the back end's
    "web-cache-poisoning",        # the cache that stores the poisoned response
})


def edge_vendor(stack: Iterable[Mapping[str, Any]] | None) -> str | None:
    """The CDN a scan's stack detection found in front of the target, if any."""
    for tech in stack or ():
        label, layer = TECHNOLOGIES.get(str(tech.get("tech")), ("", ""))
        if layer == "cdn":
            return label
    return None


def _edge_in(tx: HttpTransaction | None) -> str | None:
    """The CDN a single response passed through, read off its headers."""
    if tx is None:
        return None
    observer = StackObserver()
    observer.observe({k: v for k, v in (tx.response_headers or {}).items()
                      if k.lower() != "set-cookie"}, "")
    return edge_vendor(d.to_dict() for d in observer.detected())


def observed_at(finding: Finding, edge: str | None) -> tuple[str, str | None]:
    """(``edge`` | ``application`` | "", the CDN's name) for one finding, given the CDN
    in front of its host (None when there is none or it is not known)."""
    if finding.check_id in AT_TERMINATION:
        vendor = _edge_in(finding.transaction) or edge
        if vendor:
            return EDGE, vendor
    if finding.transaction is not None:
        return APPLICATION, None
    return "", None


def attribute(findings: list[Finding], stack: Iterable[Mapping[str, Any]] | None,
              seed_url: str) -> list[Finding]:
    """The findings with ``observed_at`` (and ``edge``) recorded in their evidence.
    The scan's CDN applies to findings on the seed's host; any other host is judged
    from the finding's own response only."""
    edge = edge_vendor(list(stack or ()))
    seed_host = (urlsplit(seed_url).hostname or "").lower()
    out: list[Finding] = []
    for f in findings:
        host_edge = edge if (urlsplit(f.target_url).hostname or "").lower() == seed_host else None
        at, vendor = observed_at(f, host_edge)
        ev = f.evidence or {}
        if not at or (ev.get("observed_at") == at and ev.get("edge") == vendor):
            out.append(f)
            continue
        out.append(replace(f, evidence={**ev, "observed_at": at,
                                        **({"edge": vendor} if vendor else {})}))
    return out
