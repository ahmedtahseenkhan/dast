"""One finding per thing, reported at the scope the thing lives at.

The dedup key ``(check_id, target_url, param, location)`` was wrong in both directions:

* **too fine** — a condition of the *host* (a response header the edge adds to every
  page, a ``Server`` banner, a CSP policy, a shared script without SRI) was reported
  once per crawled page: 52 of 82 findings on one client scan were two headers;
* **too coarse** — two distinct things one check reports at one URL (Apache, OpenSSL
  and PHP in one banner; two kinds of secret; a Unix and a Windows path; two JWT
  weaknesses) shared a key, and all but the most confident were silently dropped.

:func:`normalize` fixes both in one pass, which the orchestrator runs before reporting:

1. split a composite finding that lists independent items (security-headers names
   every missing header) into one finding per item;
2. give each finding of a multi-finding check its ``subject``, which joins the key;
3. deduplicate on the corrected key;
4. merge host-level findings that agree on check, subject, parameter and location into
   one finding per host, listing the pages it was seen on.

Fingerprints change only where the defect was: a finding with no subject that is not
host-level keeps exactly the fingerprint it had. Where one changes, the finding records
the fingerprints it replaces (``legacy_fingerprints``) so the repository can carry a
recorded triage verdict across. ``normalize`` is idempotent, so the diff can run an
older scan's stored findings through it and compare like with like.
"""

from __future__ import annotations

import re
from dataclasses import replace
from urllib.parse import urlsplit

from .engine import Finding

#: Checks that report several distinct things at one URL, and the evidence fields that
#: say which thing a finding is about.
_SUBJECT_FROM_EVIDENCE: dict[str, tuple[str, ...]] = {
    "cors-misconfiguration": ("detail",),
    # The resource the directive governs (script / style), not the directive's name:
    # default-src and script-src governing scripts are the same weakness.
    "csp-arbitrary-source": ("resource",),
    "csp-base-uri": ("issue",),
    "csp-unsafe-inline": ("resource",),
    "insecure-cookie": ("missing_attributes",),
    "known-vulnerable-component": ("product", "version"),
    "sensitive-data-in-client-storage": ("matched",),
    "server-version-disclosure": ("components",),
}

#: Checks whose title is a fixed label per branch and is what tells their findings
#: apart ("Unix path disclosure" / "Windows path disclosure").
_SUBJECT_FROM_TITLE = frozenset({
    "insecure-deserialization-exposure",
    "insecure-transport",
    "jwt-weakness",
    "path-disclosure",
    "sensitive-data-exposure",
})

#: Composite findings split into one finding per listed item: evidence key, title.
_SPLIT: dict[str, tuple[str, str]] = {
    "security-headers": ("missing", "Missing or weak security header: {item}"),
}

#: Findings that describe the host rather than one page or one input. Each is reported
#: once per host and subject, with the pages it was seen on.
HOST_LEVEL = frozenset({
    "cors-misconfiguration",
    "csp-arbitrary-source",
    "csp-base-uri",
    "csp-frame-ancestors",
    "csp-unsafe-eval",
    "csp-unsafe-inline",
    "insecure-cookie",
    "insecure-transport",
    "jwt-weakness",
    "known-vulnerable-component",
    # One finding per form (its action and fields are the subject), listing the pages
    # it is on: a layout's form was a finding on every page.
    "missing-csrf-token",
    "missing-sri-script",
    "missing-sri-stylesheet",
    "persistent-session-cookie",
    "postmessage-no-origin-validation",
    "security-headers",
    "sensitive-data-exposure",
    "sensitive-data-in-client-storage",
    "server-version-disclosure",
    "web-cache-poisoning",
})

#: Evidence lists unioned across the pages of a host-level finding instead of being
#: taken from one representative page.
_UNION: dict[str, str] = {
    "missing-sri-script": "resources_without_integrity",
    "missing-sri-stylesheet": "resources_without_integrity",
}

#: Pages listed on a host-level finding; the full count is kept alongside.
MAX_AFFECTED_URLS = 50
_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

#: A finding another check reports at the same URL, with more to say: (id, title) ->
#: the covering id. The sensitive-files probe and the phpinfo check both reported
#: DVWA's phpinfo.php, as two Medium findings (proof run, 2026-11-16).
_COVERED_BY = {("sensitive-file-exposure", "phpinfo() page exposed"): "phpinfo-disclosure"}


def _norm(value: object) -> str:
    if isinstance(value, (list, tuple, set, frozenset)):
        value = ", ".join(sorted(str(v) for v in value))
    return re.sub(r"\s+", " ", str(value)).strip().lower()


def subject_of(f: Finding) -> str:
    """The subject ``f`` should carry: its own if set, else derived from the rules."""
    if f.subject:
        return f.subject
    if f.check_id in _SUBJECT_FROM_TITLE:
        return _norm(f.title)
    keys = _SUBJECT_FROM_EVIDENCE.get(f.check_id)
    if not keys or not isinstance(f.evidence, dict):
        return ""
    parts = [_norm(f.evidence[k]) for k in keys if f.evidence.get(k) not in (None, "", [])]
    return " ".join(p for p in parts if p)


def host_root(url: str) -> str:
    """``scheme://host[:port]/`` — the target of a host-level finding. Always the same
    spelling, so the fingerprint does not depend on which page was crawled first."""
    try:
        parts = urlsplit(url or "")
    except ValueError:
        return url or ""
    if not parts.scheme or not parts.netloc:
        return url or ""
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}/"


def _old_key(f: Finding) -> tuple[str, str, str, str]:
    return (f.check_id, f.target_url, f.param or "", f.location or "")


def _mark_old_survivors(findings: list[Finding]) -> list[Finding]:
    """Record each finding's pre-change fingerprint, but only on the instance the old
    key would have kept (the first, most confident one per key). A sibling the old key
    dropped — the PHP finding behind an Apache one — was never reported under that
    fingerprint, so it must not inherit the verdict recorded against it."""
    survivor: dict[tuple[str, str, str, str], int] = {}
    for i, f in enumerate(findings):
        key = _old_key(f)
        j = survivor.get(key)
        if j is None or f.confidence > findings[j].confidence:
            survivor[key] = i
    keep = set(survivor.values())
    out = []
    for i, f in enumerate(findings):
        if i in keep and not f.subject:
            f = replace(f, legacy_fingerprints=f.legacy_fingerprints | {f.fingerprint})
        out.append(f)
    return out


def _split(f: Finding) -> list[Finding]:
    spec = _SPLIT.get(f.check_id)
    if spec is None or f.subject:
        return [f]
    key, title = spec
    items = f.evidence.get(key) if isinstance(f.evidence, dict) else None
    if not isinstance(items, list) or not items:
        return [f]
    # Every piece was covered by the one finding it came from, so each inherits it.
    return [
        replace(f, title=title.format(item=item), evidence={**f.evidence, key: [item]},
                subject=_norm(item))
        for item in items
    ]


def _drop_covered(findings: list[Finding]) -> list[Finding]:
    present = {(f.check_id, f.target_url) for f in findings}
    return [f for f in findings
            if (cover := _COVERED_BY.get((f.check_id, f.title))) is None
            or (cover, f.target_url) not in present]


def _dedup(findings: list[Finding]) -> list[Finding]:
    kept: dict[tuple[str, ...], Finding] = {}
    for f in findings:
        key = f.dedup_key
        existing = kept.get(key)
        if existing is None:
            kept[key] = f
            continue
        winner, loser = (f, existing) if f.confidence > existing.confidence else (existing, f)
        kept[key] = replace(
            winner, legacy_fingerprints=winner.legacy_fingerprints | loser.legacy_fingerprints
        )
    return list(kept.values())


def _pages(f: Finding) -> list[str]:
    urls = f.evidence.get("affected_urls") if isinstance(f.evidence, dict) else None
    return [str(u) for u in urls] if isinstance(urls, list) and urls else [f.target_url]


def _merge(group: list[Finding]) -> Finding:
    rep = min(group, key=lambda f: (_RANK.get(str(f.severity), 9), -f.confidence,
                                    f.target_url))
    pages = sorted({u for f in group for u in _pages(f)})
    count = max([len(pages), *(int(f.evidence.get("affected_url_count", 0) or 0)
                               for f in group if isinstance(f.evidence, dict))])
    evidence = {**rep.evidence, "affected_urls": pages[:MAX_AFFECTED_URLS],
                "affected_url_count": count}
    union_key = _UNION.get(rep.check_id)
    if union_key:
        merged = sorted({str(v) for f in group for v in (f.evidence.get(union_key) or [])})
        evidence[union_key] = merged[:20]
        if "count" in evidence:
            evidence["count"] = len(merged)
    # Only fingerprints that were reported: the per-page ones the old key produced
    # (_mark_old_survivors), not the intermediate per-page keys no scan ever stored.
    legacy = frozenset().union(*(f.legacy_fingerprints for f in group))
    return replace(
        rep,
        target_url=host_root(rep.target_url),
        evidence=evidence,
        confidence=max(f.confidence for f in group),
        verified=any(f.verified for f in group),
        legacy_fingerprints=legacy,
    )


def _aggregate(findings: list[Finding]) -> list[Finding]:
    groups: dict[tuple[str, ...], list[Finding]] = {}
    out: list[Finding | tuple[str, ...]] = []
    for f in findings:
        if f.check_id not in HOST_LEVEL:
            out.append(f)
            continue
        key = (f.check_id, host_root(f.target_url), f.subject, f.param or "",
               f.location or "")
        if key not in groups:
            groups[key] = []
            out.append(key)
        groups[key].append(f)
    return [_merge(groups[x]) if isinstance(x, tuple) else x for x in out]


def normalize(findings: list[Finding]) -> list[Finding]:
    """Split composites, attach subjects, deduplicate, aggregate host-level findings.
    Order of first appearance is kept; idempotent."""
    marked = _mark_old_survivors(list(findings))
    pieces = [p for f in marked for p in _split(f)]
    subjected = [p if p.subject else replace(p, subject=subject_of(p)) for p in pieces]
    merged = _aggregate(_dedup(_drop_covered(subjected)))
    # A fingerprint is never its own legacy. A finding the pass left as it was comes
    # back as the caller's own object, not an equal copy.
    originals: dict[str, list[Finding]] = {}
    for g in findings:
        originals.setdefault(g.fingerprint, []).append(g)
    out: list[Finding] = []
    for f in merged:
        if f.fingerprint in f.legacy_fingerprints:
            f = replace(f, legacy_fingerprints=f.legacy_fingerprints - {f.fingerprint})
        if not f.legacy_fingerprints:
            f = next((g for g in originals.get(f.fingerprint, ()) if g == f), f)
        out.append(f)
    return out


def find_fingerprint(findings: list[Finding], fingerprint: str) -> Finding | None:
    """The finding with ``fingerprint`` among ``findings`` as stored, or as
    :func:`normalize` reports them. A scan stored before host-level reporting holds a
    site-wide header once per page; the issue list shows it under its host-level
    fingerprint, and a lookup by that fingerprint must still find it."""
    for f in findings:
        if f.fingerprint == fingerprint:
            return f
    return next((f for f in normalize(findings) if f.fingerprint == fingerprint), None)


__all__ = [
    "HOST_LEVEL", "MAX_AFFECTED_URLS", "find_fingerprint", "host_root", "normalize",
    "subject_of",
]
