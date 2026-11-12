"""Email-authentication posture — SPF and DMARC (checklist "verify domain sources").

A domain without SPF/DMARC (or with a permissive policy) can be spoofed in phishing
that impersonates the target — a real risk a client pentest is expected to note. This
is a DNS-TXT concern, not an HTTP one, so it lives in the scanner core alongside the
other network probes (TLS, port scan) and never touches the network-free detection
layer.

Two layers, mirroring :mod:`scanner.tls_probe`:

* :func:`classify_email_security` — a **pure** function over already-fetched TXT
  records. Fully unit-testable, no network. This is where the policy judgement lives.
* :func:`probe_email_security` — resolves the TXT records over DNS (lazy
  ``dnspython`` import so the dependency is soft) and hands them to the classifier.

Only the apex domain is queried; a subdomain seed URL is reduced to its registrable
apex for the SPF/DMARC lookup (both are apex-level policies in practice).

"No record" and "no answer" are different results. NXDOMAIN or an empty answer means
the domain publishes nothing, which is the finding. A timeout, an unreachable or
failing nameserver, or a scanner host without DNS means nothing is known, and that
half is not judged: reporting "No SPF record" because the lookup timed out is a false
finding at 0.9 confidence. The caller is told which names went unresolved, so the
report can say SPF/DMARC was not assessed.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from .psl import registrable_domain


@dataclass(frozen=True)
class EmailWeakness:
    kind: str  # "spf-missing" | "spf-weak" | "dmarc-missing" | "dmarc-weak"
    title: str
    detail: str
    record: str  # the offending record, or "" when absent


def _spf_records(txt: list[str]) -> list[str]:
    return [t for t in txt if t.lower().startswith("v=spf1")]


def classify_email_security(
    domain: str, apex_txt: list[str] | None, dmarc_txt: list[str] | None
) -> list[EmailWeakness]:
    """Judge SPF/DMARC posture from resolved TXT records.

    ``apex_txt`` is the TXT set on ``domain``; ``dmarc_txt`` is the TXT set on
    ``_dmarc.<domain>``. ``None`` means that lookup failed, and that half is not
    judged. Returns one weakness per issue, empty when both are strong.
    """
    out: list[EmailWeakness] = []

    spf = _spf_records(apex_txt or [])
    if apex_txt is None:
        pass  # unknown, not missing
    elif not spf:
        out.append(
            EmailWeakness(
                "spf-missing",
                "No SPF record",
                f"{domain} publishes no v=spf1 record, so any host can send mail "
                "claiming to be this domain.",
                "",
            )
        )
    else:
        record = spf[0]
        low = record.lower()
        # A terminal "-all" (fail) or "~all" (softfail) is the enforcement mechanism.
        # "+all" or a missing all-qualifier means the record enforces nothing.
        if "+all" in low or not any(q in low for q in ("-all", "~all")):
            out.append(
                EmailWeakness(
                    "spf-weak",
                    "Permissive SPF policy",
                    "The SPF record does not end in an enforcing '-all' (or at least "
                    "'~all'), so it fails to constrain who may send as this domain.",
                    record,
                )
            )

    dmarc = [t for t in (dmarc_txt or []) if t.lower().startswith("v=dmarc1")]
    if dmarc_txt is None:
        pass  # unknown, not missing
    elif not dmarc:
        out.append(
            EmailWeakness(
                "dmarc-missing",
                "No DMARC record",
                f"_dmarc.{domain} publishes no DMARC policy, so receivers have no "
                "instruction to reject spoofed mail and no reporting.",
                "",
            )
        )
    else:
        record = dmarc[0]
        # p=none only monitors; it does not block spoofed mail.
        if "p=none" in record.lower().replace(" ", "") or "p=" not in record.lower():
            out.append(
                EmailWeakness(
                    "dmarc-weak",
                    "Monitoring-only DMARC policy",
                    "The DMARC policy is p=none (or unset), which only reports and does "
                    "not reject spoofed mail. Move to p=quarantine or p=reject.",
                    record,
                )
            )
    return out


def apex_domain(host: str) -> str:
    """The registrable (organisational) domain SPF/DMARC are published at, resolved
    through the Public Suffix List — ``easypaisa.com.pk`` for
    ``www.easypaisa.com.pk`` (never ``com.pk``). Empty for IPs, bare labels, and
    hosts that are themselves a public suffix: there is nothing to look up."""
    return registrable_domain(host)


async def _resolve_txt(name: str, *, timeout: float) -> list[str] | None:
    """TXT records for ``name``: ``[]`` when the name has none (NXDOMAIN, or an
    answer without TXT), ``None`` when the lookup itself failed (timeout, no reachable
    or working nameserver, dnspython unavailable). Never raises."""
    try:
        import dns.asyncresolver  # lazy: soft dependency
        import dns.resolver
    except ImportError:
        return None
    try:
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = timeout
        answer = await resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []  # the domain answered: it publishes nothing here
    except Exception:  # noqa: BLE001 — timeout, SERVFAIL, no resolver config: unknown
        return None
    records: list[str] = []
    for rdata in answer:
        # Each TXT rdata is one or more quoted strings; join them into the record.
        parts = getattr(rdata, "strings", None)
        if parts:
            records.append("".join(p.decode("utf-8", "replace") for p in parts))
        else:
            records.append(str(rdata).strip('"'))
    return records


@dataclass(frozen=True)
class EmailSecurityResult:
    weaknesses: list[EmailWeakness] = field(default_factory=list)
    #: Names whose TXT lookup failed, so their policy was not assessed.
    unresolved: list[str] = field(default_factory=list)


async def probe_email_security(host: str, *, timeout: float = 5.0) -> EmailSecurityResult:
    """Resolve SPF/DMARC for ``host``'s apex and classify. Never raises."""
    domain = apex_domain(host)
    if not domain:
        return EmailSecurityResult()
    dmarc_name = f"_dmarc.{domain}"
    apex_txt, dmarc_txt = await asyncio.gather(
        _resolve_txt(domain, timeout=timeout),
        _resolve_txt(dmarc_name, timeout=timeout),
    )
    unresolved = [n for n, txt in ((domain, apex_txt), (dmarc_name, dmarc_txt)) if txt is None]
    return EmailSecurityResult(classify_email_security(domain, apex_txt, dmarc_txt), unresolved)


__all__ = [
    "EmailSecurityResult",
    "EmailWeakness",
    "apex_domain",
    "classify_email_security",
    "probe_email_security",
]
