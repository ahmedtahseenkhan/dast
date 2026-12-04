"""Which discovered host to scan first: an exposure score with its reasons.

Invicti's "predictive risk scoring" ranks discovered sites before any scan, with a
model. This is the rules-based equivalent, and deliberately so: every point comes with
the sentence that earned it, the same host always scores the same, and nothing here
sends a request to the host. It reads what discovery and earlier scans already know —
the host's name, its DNS (addresses, CNAME), whether and when it was scanned, and its
open issues — so a host nobody has attested to is never touched to rank it.

The score is a priority for scanning, not a vulnerability rating: a high score says
"look here first", never "this host is vulnerable".
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime

#: (pattern on the host's labels, what it suggests, points). Matched on whole labels
#: and their dash/digit-separated parts, so "admin2" and "old-admin" count and
#: "badminton" does not.
_NAME_SIGNALS: tuple[tuple[re.Pattern[str], str, int], ...] = (
    (re.compile(r"^(admin|administrator|manage|manager|console|cpanel|backoffice|portal)$"),
     "an administration interface", 20),
    (re.compile(r"^(jenkins|gitlab|git|ci|cd|grafana|kibana|prometheus|jira|confluence|"
                r"sonar|sonarqube|nexus|artifactory|vault|argocd|rancher|k8s)$"),
     "a build or operations tool", 20),
    (re.compile(r"^(db|mysql|postgres|pg|redis|mongo|mongodb|elastic|es|sql|phpmyadmin)$"),
     "a database host", 20),
    (re.compile(r"^(dev|develop|development|test|testing|qa|uat|staging|stage|stg|sandbox|"
                r"preprod|pre|demo|beta)$"),
     "a non-production environment", 15),
    (re.compile(r"^(old|legacy|backup|bak|archive|deprecated|v1|retired|temp|tmp)$"),
     "a legacy or backup system", 15),
    (re.compile(r"^(vpn|remote|rdp|citrix|owa|webmail|mail|sso|auth|login|id|idp|sts)$"),
     "a sign-in or remote-access service", 10),
)

#: The last CNAME target ends in one of these: a hosted service that frees the name
#: when the resource is deleted (detection/checks/subdomain_takeover.py).
def _takeover_domains() -> dict[str, str]:
    from detection.checks.subdomain_takeover import _FINGERPRINTS

    return {domain: provider for provider, _, domains in _FINGERPRINTS for domain in domains}


_NEVER_SCANNED = 25
_STALE_DAYS = 90
_STALE = 10
_ISSUE_POINTS = {"critical": 30, "high": 20, "medium": 8}
_BASE = 10
HIGH, MEDIUM, LOW = "high", "medium", "low"


@dataclass(frozen=True)
class Exposure:
    score: int
    band: str
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"score": self.score, "band": self.band, "reasons": list(self.reasons)}


def _parts(host: str) -> set[str]:
    labels = host.lower().split(".")[:-2] or host.lower().split(".")[:1]
    out: set[str] = set()
    for label in labels:
        out.add(label)
        out.update(p for p in re.split(r"[-_\d]+", label) if p)
    return out


def _private(addresses: Iterable[str]) -> list[str]:
    out = []
    for raw in addresses:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            out.append(raw)
    return out


def score_host(
    host: str,
    *,
    addresses: Iterable[str] = (),
    cname_chain: Iterable[str] = (),
    last_scanned: datetime | None = None,
    open_issues: Mapping[str, int] | None = None,
    now: datetime,
) -> Exposure:
    """The host's exposure score (0-100), band and reasons, from what is known."""
    points = _BASE
    reasons: list[str] = []
    addresses = list(addresses)
    chain = [c.lower().rstrip(".") for c in cname_chain if c]

    seen_kinds: set[str] = set()
    parts = _parts(host)
    for pattern, kind, value in _NAME_SIGNALS:
        hit = next((p for p in sorted(parts) if pattern.match(p)), None)
        if hit and kind not in seen_kinds:
            seen_kinds.add(kind)
            points += value
            reasons.append(f"Its name (“{hit}”) suggests {kind}: +{value}.")

    if chain and not addresses:
        last = chain[-1]
        provider = next((p for d, p in _takeover_domains().items()
                         if last == d or last.endswith("." + d)), None)
        if provider:
            points += 35
            reasons.append(f"It points at {provider} ({last}) but has no address: the "
                           "resource may have been deleted, leaving the name open to "
                           "takeover: +35.")
        else:
            points += 10
            reasons.append(f"It has a CNAME ({last}) but no address: +10.")
    private = _private(addresses)
    if private:
        points += 10
        reasons.append(f"A public name points at a private address ({private[0]}): +10.")

    if last_scanned is None:
        points += _NEVER_SCANNED
        reasons.append(f"It has never been scanned: +{_NEVER_SCANNED}.")
    else:
        days = (now - last_scanned).days
        if days > _STALE_DAYS:
            points += _STALE
            reasons.append(f"It was last scanned {days} days ago: +{_STALE}.")

    worst = next((sev for sev in ("critical", "high", "medium")
                  if (open_issues or {}).get(sev)), None)
    if worst is not None:
        count = (open_issues or {})[worst]
        points += _ISSUE_POINTS[worst]
        reasons.append(f"It has {count} open {worst} issue{'s' if count != 1 else ''} "
                       f"from an earlier scan: +{_ISSUE_POINTS[worst]}.")

    score = max(0, min(100, points))
    band = HIGH if score >= 60 else MEDIUM if score >= 35 else LOW
    if not reasons:
        reasons.append("Nothing about it stands out from what is known.")
    return Exposure(score, band, reasons)
