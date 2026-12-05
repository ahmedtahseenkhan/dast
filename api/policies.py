"""Scan policies: which checks a scan runs.

A policy is a set of entries from the check catalog (``detection/catalog.py``). Built-in
policies are computed from the metadata each check already declares (OWASP category,
CWEs, kind), and the compliance policies from the framework mappings, so a check added
later joins every policy whose rule it meets with no hand list to update.

A policy only narrows what a scan runs. It never widens it: a check a policy names
still needs its prerequisite (the destructive opt-in, a reachable out-of-band
collaborator, the browser, a second identity), and the scan's coverage panel says
when one was missing.

Ids. ``deep`` and ``light`` are the two profiles that came before policies, kept with
their meaning, so every stored scan, saved target and schedule stays valid and the
``profile`` field everywhere carries a policy id. Custom policies are ``custom-<hex>``.

A custom policy stores the checks it enables and the catalog it was saved against
(``known``). With ``include_new`` on (the default) a check added in a later release is
enabled automatically, as Invicti does for new security checks; with it off the
policy runs exactly what was ticked.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from functools import cache
from typing import Any

from detection.attack import AttackSettings
from detection.catalog import (
    POST_SCAN_ENTRIES,
    CatalogEntry,
    catalog,
    catalog_ids,
    entries,
)
from detection.taxonomy import VULNERABILITY

GENERAL = "general"
FOCUSED = "focused"
COMPLIANCE = "compliance"
CUSTOM = "custom"
GROUPS = (GENERAL, FOCUSED, COMPLIANCE, CUSTOM)

FULL = "deep"
LIGHT = "light"
CUSTOM_PREFIX = "custom-"
#: The stored ``profile`` columns are 32 characters wide.
MAX_ID_LENGTH = 32


@dataclass(frozen=True)
class Policy:
    id: str
    name: str
    description: str
    group: str
    checks: frozenset[str]
    builtin: bool = True
    #: Custom policies: the policy it was cloned from, whether checks added after it
    #: was saved are enabled, and the catalog it was saved against.
    base: str | None = None
    include_new: bool = False
    known: frozenset[str] = field(default_factory=frozenset)
    #: Which inputs the active pass attacks (detection/attack.py); None = every one.
    attack: AttackSettings | None = None
    created_by: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None

    def enabled(self) -> frozenset[str]:
        """The catalog ids this policy runs today."""
        ids = catalog_ids()
        if self.include_new:
            return (self.checks | (ids - self.known)) & ids
        return self.checks & ids

    @property
    def is_full(self) -> bool:
        return self.enabled() == catalog_ids()

    def to_dict(self) -> dict[str, Any]:
        enabled = self.enabled()
        return {
            "id": self.id, "name": self.name, "description": self.description,
            "group": self.group, "builtin": self.builtin,
            "checks": sorted(enabled), "check_count": len(enabled),
            "catalog_size": len(catalog_ids()), "base": self.base,
            "include_new": self.include_new,
            "attack": self.attack.to_dict() if self.attack is not None else None,
            "created_by": self.created_by, "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


def _where(rule: Callable[[CatalogEntry], bool]) -> frozenset[str]:
    return frozenset(e.id for e in entries() if rule(e))


def _category(*cats: str) -> Callable[[CatalogEntry], bool]:
    return lambda e: e.owasp_category in cats


def _can_report(*cwes: str) -> Callable[[CatalogEntry], bool]:
    wanted = set(cwes)
    return lambda e: bool(wanted & set(e.cwes))


@cache
def _builtins() -> tuple[Policy, ...]:
    from detection.orchestrator import _LIGHT_CHECK_IDS
    from reports.compliance.mappings import STANDARDS

    post_scan = frozenset(e.id for e in POST_SCAN_ENTRIES)
    general = (
        Policy(
            FULL, "Full scan",
            "Every check NovaScan has, including checks added in later releases. "
            "The default.",
            GENERAL, catalog_ids(),
        ),
        Policy(
            LIGHT, "Light",
            "Recon, server configuration and passive checks, plus the TLS, mail and "
            "storage steps. No injection sweeps, nothing that sends attack payloads "
            "to inputs.",
            GENERAL, (_LIGHT_CHECK_IDS | post_scan) & catalog_ids(),
        ),
        Policy(
            "vulnerabilities", "Vulnerabilities only",
            "Every check that reports a vulnerability. Leaves out the hardening checks "
            "(security headers, banners, disclosure, policy settings) and notes.",
            GENERAL, _where(lambda e: e.kind == VULNERABILITY),
        ),
        Policy(
            "crawl-only", "Crawl only",
            "Maps pages and inputs and runs no checks. Use it to confirm scope and "
            "sign-in before a long scan.",
            GENERAL, frozenset(),
        ),
    )
    focused = (
        Policy(
            "injection", "Injection",
            "OWASP A03 Injection: SQL, NoSQL, command, code, template, LDAP, XPath, "
            "CRLF and mail header injection, and cross-site scripting.",
            FOCUSED, _where(_category("A03")),
        ),
        Policy(
            "xss", "Cross-site scripting",
            "Reflected, stored and DOM-based XSS, and every other check that can "
            "report CWE-79.",
            FOCUSED, _where(_can_report("CWE-79")),
        ),
        Policy(
            "sqli", "SQL injection",
            "Error, boolean, time-based and out-of-band SQL injection, including "
            "through GraphQL arguments.",
            FOCUSED, _where(_can_report("CWE-89")),
        ),
        Policy(
            "access-control", "Access control",
            "OWASP A01 and the API authorization categories: IDOR and BOLA, privilege "
            "escalation, authorization bypass, mass assignment, path traversal, CSRF "
            "and open redirect.",
            FOCUSED, _where(_category("A01", "API1", "API3", "API5")),
        ),
        Policy(
            "auth-session", "Authentication and session",
            "OWASP A07 and API2: login, lockout, enumeration, default credentials, "
            "password reset, session tokens, fixation and logout, and JWT signatures.",
            FOCUSED, _where(lambda e: e.owasp_category in ("A07", "API2")
                            or "CWE-347" in e.cwes),
        ),
    )
    compliance = tuple(
        Policy(
            standard.key, standard.name,
            "The checks that can report a weakness mapped to one of this framework's "
            "controls, so the scan tests what its compliance report asks about.",
            COMPLIANCE, _where(_can_report(*standard.mapped_cwes)),
        )
        for standard in STANDARDS.values()
    )
    return (*general, *focused, *compliance)


def builtin_policies() -> list[Policy]:
    return list(_builtins())


def builtin(policy_id: str) -> Policy | None:
    return next((p for p in _builtins() if p.id == policy_id), None)


def is_custom_id(policy_id: str) -> bool:
    return policy_id.startswith(CUSTOM_PREFIX)


def new_custom_id() -> str:
    return CUSTOM_PREFIX + secrets.token_hex(6)


def custom_from_row(row: dict[str, Any]) -> Policy:
    return Policy(
        id=row["id"], name=row["name"], description=row.get("description") or "",
        group=CUSTOM, checks=frozenset(row.get("checks") or ()), builtin=False,
        base=row.get("base"), include_new=bool(row.get("include_new", True)),
        known=frozenset(row.get("known") or ()),
        attack=AttackSettings.from_dict(row.get("attack")), created_by=row.get("created_by"),
        created_at=row.get("created_at"), updated_at=row.get("updated_at"),
    )


def unknown_checks(ids: Iterable[str]) -> list[str]:
    """Ids not in the catalog, sorted, for a 422 that names them."""
    known = catalog_ids()
    return sorted({i for i in ids if i not in known})


def excluded(policy: Policy) -> list[str]:
    """Catalog ids the policy leaves out, in catalog order."""
    enabled = policy.enabled()
    return [i for i in catalog() if i not in enabled]


def scan_summary(policy: Policy) -> dict[str, Any]:
    """What a scan result records about its policy: enough to word the report and
    to compare two scans after the policy itself has been edited or deleted."""
    enabled = policy.enabled()
    return {
        "id": policy.id, "name": policy.name, "group": policy.group,
        "builtin": policy.builtin, "full": policy.is_full,
        "checks": sorted(enabled), "excluded": excluded(policy),
        "catalog_size": len(catalog_ids()),
        "attack": policy.attack.to_dict() if policy.attack is not None else None,
    }


def full_catalog_scan(row: Mapping[str, Any]) -> bool:
    """Whether a stored scan ran the whole catalog over the whole site: not a retest,
    a continuation or a changed-pages-only scan (each tests part of it), and its policy
    (or, before policies were recorded, its profile) was the full one. Views that read
    "the newest scan of a host" prefer such a scan, so a focused or partial scan does
    not stand in for everything that is known about the host."""
    if row.get("retest_of") or row.get("continues") or row.get("incremental_of"):
        return False
    policy = (row.get("result") or {}).get("policy")
    if isinstance(policy, Mapping):
        return bool(policy.get("full"))
    return str(row.get("profile") or FULL) == FULL
