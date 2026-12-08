"""The check catalog: every test a scan can run, described by the metadata it declares.

Scan policies (``api/policies.py``) choose from this list, the policy editor shows
it, and compliance coverage asks it which CWEs a set of checks can report.

It is read off the engine itself: ``build_default_engine`` with every collaborator
present (out-of-band collaborator, browser, second identity, API definition,
destructive opt-in), once as a web scan and once as an API scan. A check added to the
engine is therefore in the catalog with no second list to keep. What a check needs
before it can run is found the same way, by building the engine without that
collaborator and seeing which checks disappear. Only the post-scan steps the scan
runner performs outside the engine (TLS, smuggling, mail DNS, …) are declared here,
since they have no class to read.

Guardrails (``tests/test_check_catalog.py``): every check the engine can build is
listed; every CWE a check's source can emit is declared (``cwe`` plus
``also_cwes``); every finding the scan runner builds belongs to a post-scan entry.
"""

from __future__ import annotations

import inspect
import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache
from typing import Any

from .taxonomy import HARDENING, NOTE, VULNERABILITY, kind_for

#: Stages, in the order a scan runs them.
PASSIVE = "passive"
SITE = "site"
FLOW = "flow"
ACTIVE = "active"
POST_SCAN = "post-scan"
STAGES = (PASSIVE, SITE, FLOW, ACTIVE, POST_SCAN)

#: What a check needs before it can run at all. A policy may include it either way;
#: without the prerequisite it simply does not run, and the scan's coverage panel
#: already says so.
NEEDS_DESTRUCTIVE = "destructive"
NEEDS_OAST = "oast"
NEEDS_BROWSER = "browser"
NEEDS_SECOND_IDENTITY = "second-identity"
NEEDS_LOGIN = "login"
NEEDS_API_DEFINITION = "api-definition"

#: Risk classes, least to most intrusive; a check listed under two classes (the
#: passive and the flow half of ``secret-in-url``) takes the more intrusive one.
_RISK_ORDER = ("passive", "safe", "intrusive", "destructive")
_KIND_ORDER = (NOTE, HARDENING, VULNERABILITY)

#: Checks the engine always builds but which return nothing without their
#: collaborator. Building the engine without it cannot reveal these, so they are
#: declared; the guardrail test keeps every id real.
_STATIC_NEEDS: dict[str, tuple[str, ...]] = {
    "dom-xss": (NEEDS_BROWSER,),
    "sensitive-data-in-client-storage": (NEEDS_BROWSER,),
    "postmessage-no-origin-validation": (NEEDS_BROWSER,),
    "idor-bola": (NEEDS_SECOND_IDENTITY,),
    "vertical-privilege-escalation": (NEEDS_SECOND_IDENTITY,),
}


@dataclass(frozen=True)
class CatalogEntry:
    """One selectable test. ``id`` is the check's ``check_id`` (or, for a post-scan
    step, the id policies select it by)."""

    id: str
    name: str
    stages: tuple[str, ...]
    risk: str
    owasp: str
    #: Every CWE a finding from this entry can carry, primary first.
    cwes: tuple[str, ...]
    severity: str
    kind: str
    needs: tuple[str, ...] = ()
    site_types: tuple[str, ...] = ("web", "api")
    summary: str = ""
    #: Every finding id this entry can report: its own id first, then the others its
    #: check declares (``also_emits``) or, for a post-scan step, the step's ids.
    emits: tuple[str, ...] = ()
    #: Post-scan steps only: the step's name as the scan runner records it.
    step: str = ""
    #: Its check tries only the scan policy's first N payloads per technique when the
    #: policy sets a payload limit (``payload_limited`` on the check; attack.limited).
    payload_limited: bool = False

    @property
    def owasp_category(self) -> str:
        """``A03``, ``API3``, ``LLM01``; "" when the check names no category."""
        return self.owasp.split(":", 1)[0].strip() if self.owasp else ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "stages": list(self.stages),
            "risk": self.risk, "owasp": self.owasp,
            "owasp_category": self.owasp_category, "cwes": list(self.cwes),
            "severity": self.severity, "kind": self.kind, "needs": list(self.needs),
            "site_types": list(self.site_types), "summary": self.summary,
        }


def _post(
    id_: str, name: str, step: str, *, risk: str, owasp: str, cwes: tuple[str, ...],
    severity: str, emits: tuple[str, ...], summary: str, needs: tuple[str, ...] = (),
) -> CatalogEntry:
    kinds = {kind_for(i) for i in emits}
    kind = max(kinds, key=_KIND_ORDER.index)
    return CatalogEntry(
        id=id_, name=name, stages=(POST_SCAN,), risk=risk, owasp=owasp, cwes=cwes,
        severity=severity, kind=kind, needs=needs, summary=summary, emits=emits,
        step=step,
    )


#: The scan runner's own steps (``api/state.py``), after the engine's passes. Each
#: ``step`` is the name ``_post_pass`` records an error under.
POST_SCAN_ENTRIES: tuple[CatalogEntry, ...] = (
    _post(
        "tls-configuration", "TLS configuration and certificate", "TLS configuration",
        risk="safe", owasp="A02:2021 Cryptographic Failures",
        cwes=("CWE-327", "CWE-295"), severity="high",
        emits=("tls-configuration", "tls-untrusted-certificate"),
        summary="Protocol versions and cipher suites the server accepts, and whether "
        "its certificate chain is trusted.",
    ),
    _post(
        "http-request-smuggling", "HTTP request smuggling", "HTTP request smuggling",
        risk="intrusive", owasp="A05:2021 Security Misconfiguration",
        cwes=("CWE-444",), severity="high", emits=("http-request-smuggling",),
        summary="Whether a front end and the server behind it disagree on where a "
        "request ends (CL.TE / TE.CL), using timing-safe probes.",
    ),
    _post(
        "email-security", "Mail spoofing protection (SPF, DMARC)", "email SPF/DMARC",
        risk="safe", owasp="A05:2021 Security Misconfiguration", cwes=("CWE-16",),
        severity="low",
        emits=("email-spf-missing", "email-spf-weak", "email-dmarc-missing",
               "email-dmarc-weak"),
        summary="DNS lookups of the domain's SPF and DMARC records. Sends nothing to "
        "the target's web server.",
    ),
    _post(
        "cloud-storage-exposure", "Public cloud storage buckets", "cloud storage",
        risk="safe", owasp="A05:2021 Security Misconfiguration", cwes=("CWE-16",),
        severity="high", emits=("cloud-storage-exposure",),
        summary="Buckets the pages refer to, or named after the domain, that list "
        "their contents to anyone.",
    ),
    _post(
        "websocket-security", "WebSocket origin check and transport", "WebSocket security",
        risk="intrusive", owasp="A05:2021 Security Misconfiguration",
        cwes=("CWE-346", "CWE-319"), severity="high",
        emits=("websocket-no-origin-validation", "websocket-cleartext"),
        needs=(NEEDS_BROWSER,),
        summary="WebSocket endpoints the app opened: cross-origin handshakes accepted, "
        "or the socket carried over cleartext.",
    ),
    _post(
        "session-fixation", "Session fixation", "session fixation",
        risk="intrusive", owasp="A07:2021 Identification and Authentication Failures",
        cwes=("CWE-384",), severity="medium", emits=("session-fixation",),
        needs=(NEEDS_LOGIN,),
        summary="Whether the session id survives signing in, so one planted before "
        "login is valid after it.",
    ),
    _post(
        "logout-not-invalidated", "Logout invalidates the session", "logout invalidation",
        risk="intrusive", owasp="A07:2021 Identification and Authentication Failures",
        cwes=("CWE-613",), severity="medium", emits=("logout-not-invalidated",),
        needs=(NEEDS_LOGIN,),
        summary="Whether a session still works after signing out, on its own "
        "throwaway login.",
    ),
)


_RST = re.compile(r"``|`|\*\*")


def _summary(cls: type) -> str:
    """The first paragraph of the class's *own* docstring, or "". Base-class and
    ``ABC`` docstrings say nothing about the check."""
    doc = cls.__dict__.get("__doc__")
    if not doc:
        return ""
    first = inspect.cleandoc(doc).split("\n\n", 1)[0]
    text = " ".join(_RST.sub("", first).split())
    return text if len(text) <= 300 else text[:297].rsplit(" ", 1)[0] + "…"


def _stub() -> object:
    """A collaborator the engine only stores at build time."""
    return object()


def _build(*, destructive: bool = True, oast: bool = True,
           api_definition: bool = True) -> dict[str, list[tuple[str, Any]]]:
    """check id -> [(stage, check)] across a web and an API build of the engine."""
    from scanner.importers.model import Operation

    from .orchestrator import build_default_engine

    out: dict[str, list[tuple[str, Any]]] = {}
    for site_type in ("web", "api"):
        engine = build_default_engine(
            oast=_stub() if oast else None,
            idor_secondary=_stub(),
            dom_renderer=_stub(),
            allow_destructive=destructive,
            profile="deep",
            site_type=site_type,
            api_operations=[Operation(method="GET", path="/")] if api_definition else None,
            anonymous_prober=_stub() if api_definition else None,
            fresh_prober=_stub(),
            graphql_schema={"types": {}} if api_definition else None,
            idor_anonymous=_stub(),
        )
        for stage, checks in ((PASSIVE, engine.passive_checks), (SITE, engine.site_checks),
                              (FLOW, engine.flow_checks), (ACTIVE, engine.active_checks)):
            for check in checks:
                out.setdefault(check.check_id, []).append((f"{site_type}:{stage}", check))
    return out


def _site_types(placements: list[tuple[str, Any]]) -> tuple[str, ...]:
    seen = {p.split(":", 1)[0] for p, _ in placements}
    return tuple(t for t in ("web", "api") if t in seen)


@cache
def catalog() -> dict[str, CatalogEntry]:
    """Every entry by id: engine checks in stage order, then the post-scan steps."""
    full = _build()
    without_destructive = set(_build(destructive=False))
    without_oast = set(_build(oast=False))
    without_definition = set(_build(api_definition=False))

    entries: dict[str, CatalogEntry] = {}
    for check_id, placements in sorted(
        full.items(),
        key=lambda kv: (min(STAGES.index(p.split(":", 1)[1]) for p, _ in kv[1]), kv[0]),
    ):
        checks = [c for _, c in placements]
        primary = checks[0]
        stages = tuple(s for s in STAGES if any(p.endswith(":" + s) for p, _ in placements))
        risks = {getattr(c.risk_class, "value", str(c.risk_class)) for c in checks}
        cwes: list[str] = []
        for c in checks:
            for cwe in (c.cwe, *getattr(c, "also_cwes", ())):
                if cwe and cwe not in cwes:
                    cwes.append(cwe)
        emits = list(dict.fromkeys(
            [check_id, *(i for c in checks for i in getattr(c, "also_emits", ()))]))
        needs: list[str] = []
        if check_id not in without_destructive:
            needs.append(NEEDS_DESTRUCTIVE)
        if check_id not in without_oast:
            needs.append(NEEDS_OAST)
        if check_id not in without_definition:
            needs.append(NEEDS_API_DEFINITION)
        needs.extend(_STATIC_NEEDS.get(check_id, ()))
        entries[check_id] = CatalogEntry(
            id=check_id,
            name=primary.name,
            stages=stages,
            risk=max(risks, key=lambda r: _RISK_ORDER.index(r) if r in _RISK_ORDER else 0),
            owasp=primary.owasp or "",
            cwes=tuple(cwes),
            severity=getattr(primary.severity, "value", str(primary.severity)),
            kind=kind_for(check_id),
            needs=tuple(needs),
            site_types=_site_types(placements),
            summary=next((s for s in (_summary(type(c)) for c in checks) if s), ""),
            emits=tuple(emits),
            payload_limited=any(getattr(c, "payload_limited", False) for c in checks),
        )
    for entry in POST_SCAN_ENTRIES:
        entries[entry.id] = entry
    return entries


def catalog_ids() -> frozenset[str]:
    return frozenset(catalog())


def entries(ids: Iterable[str] | None = None) -> list[CatalogEntry]:
    """Catalog entries in catalog order, limited to ``ids`` when given."""
    wanted = None if ids is None else set(ids)
    return [e for e in catalog().values() if wanted is None or e.id in wanted]


def cwes_for(ids: Iterable[str]) -> frozenset[str]:
    """Every CWE the given entries can report."""
    cat = catalog()
    return frozenset(cwe for i in ids if i in cat for cwe in cat[i].cwes)


@cache
def _by_finding_id() -> dict[str, CatalogEntry]:
    index: dict[str, CatalogEntry] = {}
    for entry in catalog().values():
        for finding_id in entry.emits or (entry.id,):
            index.setdefault(finding_id, entry)
    return index


def entry_for_finding(finding_id: str) -> CatalogEntry | None:
    """The catalog entry whose check reports findings with this id, or None for an id
    no scan check reports (a mobile finding, the coverage note)."""
    return _by_finding_id().get(finding_id)


def post_scan_step(step: str) -> CatalogEntry | None:
    """The post-scan entry whose step is named ``step``."""
    return next((e for e in POST_SCAN_ENTRIES if e.step == step), None)
