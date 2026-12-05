"""Flow checks: authorization-schema bypass and vertical privilege escalation.

Two access-control gaps that IDOR (object-level) does not cover:

  * **#72 Authorization-schema bypass (WSTG-ATHZ-02, CWE-284)** — an endpoint the
    current session is *denied* (401/403) becomes reachable by tampering with the
    request: a method override, a path-casing/encoding/traversal variant, or a
    trailing-slash trick. Needs no second identity — it tests the primary session's
    own forbidden endpoints. A finding requires a variant to return substantive 2xx
    content where the plain request was refused, verified by reproduction.

  * **#71 Vertical privilege escalation (WSTG-ATHZ-03, CWE-269)** — a *lower*-privilege
    identity reaches a privileged-looking endpoint (``/admin``, ``/manage``,
    ``/config`` …) with substantive content. Uses the scan's identities at level
    ``lower`` (personas, or the older second identity; detection/identities.py); a
    ``peer`` is another user at the main account's level and is left to IDOR. Function
    privilege can't be judged with certainty from outside, so this reports at moderate
    confidence with the privileged-path heuristic stated in the evidence.
"""

from __future__ import annotations

import re
from difflib import SequenceMatcher
from urllib.parse import urljoin, urlsplit, urlunsplit

from scanner.inputs import canonical_endpoint
from scanner.transport import Prober, ProbeRequest

from ..cvss import BROKEN_ACCESS_CONTROL
from ..engine import Finding, Severity
from ..identities import LOWER, SECOND_IDENTITY, Identity, joined
from ..responder import all_application, catch_all_page, is_application, same_page
from ..signed_in import refusal_in_page
from ._reader_text import page_markup
from .base import FlowCheck

_FORBIDDEN = {401, 403}
_MIN_BODY = 64
_MAX_ENDPOINTS = 40
#: Pages read as each identity to compare what the app offers them (crawl order, so
#: the landing pages and their navigation first).
_NAV_PAGES = 6
_HREF = re.compile(r"""<a\b[^>]*\bhref\s*=\s*["']?([^"'\s>]+)""", re.IGNORECASE)
_SAME = 0.9

#: Tags a team uses for routes only staff should reach. Matched case-insensitively
#: on a word boundary, so "administration" counts and "badminton" does not.
_PRIVILEGED_TAG = re.compile(
    r"\b(admin|administration|administrative|internal|staff|management|manage|"
    r"moderation|moderator|superuser|ops|operations|back.?office)\b",
    re.IGNORECASE,
)

# Paths that suggest a privileged/administrative function.
_PRIVILEGED_PATH = re.compile(
    r"/(admin|administrator|manage|management|console|config|settings|dashboard|"
    r"internal|staff|moderator|superuser|users?/\d+/(edit|delete)|api/admin)",
    re.IGNORECASE,
)


def _ratio(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


async def _catch_all(url: str, prober: Prober, cache: dict):  # type: ignore[no-untyped-def]
    """The host's catch-all page (see ``responder.catch_all_page``), fetched once per
    host per run."""
    parts = urlsplit(url)
    host = f"{parts.scheme}://{parts.netloc}"
    if host not in cache:
        cache[host] = await catch_all_page(url, prober)
    return cache[host]


def _bypass_variants(url: str) -> list[tuple[str, ProbeRequest]]:
    """(label, request) pairs that attempt to slip past a path/method authz rule."""
    parts = urlsplit(url)
    path = parts.path or "/"
    variants: list[tuple[str, ProbeRequest]] = []

    def at(new_path: str) -> str:
        return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, ""))

    # Path tampering that a naive prefix/exact-match rule may miss.
    cased = path.upper() if path != path.upper() else path + "/%2e"
    variants.append(("trailing-slash", ProbeRequest("GET", at(path + "/"))))
    variants.append(("dot-segment", ProbeRequest("GET", at(path + "/."))))
    variants.append(("uppercased", ProbeRequest("GET", at(cased))))
    variants.append(("semicolon", ProbeRequest("GET", at(path + ";/"))))
    variants.append(("encoded-slash", ProbeRequest("GET", at(path + "%2f"))))
    # Method override — a gateway may authorize on GET but pass POST through as GET.
    variants.append(
        ("method-override",
         ProbeRequest("POST", url, headers={"X-HTTP-Method-Override": "GET"}))
    )
    return variants


class AuthorizationBypassCheck(FlowCheck):
    check_id = "authorization-bypass"
    name = "Authorization-schema bypass"
    cwe = "CWE-284"
    owasp = "A01:2021 Broken Access Control"
    severity = Severity.HIGH
    cvss = BROKEN_ACCESS_CONTROL

    async def run(
        self, inputs: list, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del inputs
        self._catch_all_cache: dict = {}
        findings: list[Finding] = []
        seen: set[str] = set()
        for url in endpoints:
            canon = canonical_endpoint(url)
            if canon in seen:
                continue
            seen.add(canon)
            if len(seen) > _MAX_ENDPOINTS:
                break
            finding = await self._probe(url, prober)
            if finding is not None:
                findings.append(finding)
        return findings

    async def _probe(self, url: str, prober: Prober) -> Finding | None:
        base = await prober.send(ProbeRequest("GET", url))
        if not base.ok or base.transaction is None:
            return None
        if base.transaction.status_code not in _FORBIDDEN:
            return None  # not a denied endpoint → nothing to bypass
        if not is_application(base.transaction):
            # A WAF block or bot challenge 403 is the edge refusing us, not the app's
            # access rule. A variant that slips past the WAF has bypassed nothing the
            # application enforces.
            return None
        shell = await _catch_all(url, prober, self._catch_all_cache)

        for label, req in _bypass_variants(url):
            hit = await self._variant_grants(prober, req, shell)
            if hit is None:
                continue
            confirm = await self._variant_grants(prober, req, shell)  # reproduce
            if confirm is None:
                continue
            return Finding(
                check_id=self.check_id,
                title=f"Authorization bypass — '{label}' reached a forbidden endpoint",
                severity=self.severity,
                confidence=0.8,
                cwe=self.cwe,
                cvss=self.cvss,
                target_url=url,
                location="path",
                method=req.method,
                owasp=self.owasp,
                evidence={
                    "technique": label,
                    "denied_status": base.transaction.status_code,
                    "bypass_status": confirm.status_code,
                    "note": "The plain request was refused, but this variant returned "
                    "substantive content — the authorization rule is bypassable.",
                },
                remediation=(
                    "Enforce authorization on the normalised request after routing, not "
                    "on the raw path or method. Canonicalise the path (case, encoding, "
                    "trailing separators) and ignore method-override headers before the "
                    "access-control decision."
                ),
                transaction=confirm,
                verified=True,  # refused plainly, then reproduced 200 with content
            )
        return None

    @staticmethod
    async def _variant_grants(prober: Prober, req: ProbeRequest, shell=None):  # type: ignore[no-untyped-def]
        r = await prober.send(req)
        if not r.ok or r.transaction is None:
            return None
        tx = r.transaction
        if tx.status_code != 200 or len(tx.text) < _MIN_BODY or not is_application(tx):
            return None
        if refusal_in_page(tx):
            return None  # a 200 that says, in words, the caller may not have it
        if shell is not None and same_page(tx, shell):
            # /API/admin falling through to the single-page app's shell: the host
            # serves that page for every path, so reaching it reached nothing.
            return None
        return tx


class VerticalPrivEscCheck(FlowCheck):
    check_id = "vertical-privilege-escalation"
    name = "Vertical privilege escalation"
    cwe = "CWE-269"
    owasp = "A01:2021 Broken Access Control"
    severity = Severity.HIGH
    cvss = BROKEN_ACCESS_CONTROL

    def __init__(
        self, secondary: Prober | None = None, operations: list | None = None,
        identities: list[Identity] | None = None,
    ) -> None:
        # The lower-privilege identities; the primary scan session is assumed the
        # higher-privilege one. ``secondary`` is the older single second identity.
        others = list(identities or [])
        if secondary is not None and not others:
            others = [Identity(SECOND_IDENTITY, LOWER, secondary)]
        self._lower = [i for i in others if i.level == LOWER]
        #: Privileged pages asked of a lower identity in the last run, or None before it
        #: ran: zero says no page was offered to the main account only (coverage notes).
        self.pages_tested: int | None = None
        # An API definition's own tags say what a route is *for*, which its path
        # frequently does not: /v2/tenants/{id}/billing tagged "admin" looks
        # unremarkable to a path regex and is exactly what this check exists to test.
        self._privileged_urls = {
            op.url
            for op in (operations or [])
            if op.url
            and op.method.upper() == "GET"
            and any(_PRIVILEGED_TAG.search(tag) for tag in getattr(op, "tags", ()))
        }

    async def run(
        self, inputs: list, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del inputs
        if not self._lower:
            return []
        self.pages_tested = 0
        self._catch_all_cache: dict = {}
        mine = await self._links(endpoints, prober)
        # What the app offers the primary and not each lower identity.
        offered = {i.label: mine - await self._links(endpoints, i.prober)
                   for i in self._lower}
        findings: list[Finding] = []
        seen: set[str] = set()
        # Spec-tagged privileged operations first: the document naming a route
        # administrative is stronger evidence than its path shape.
        for url in [*self._privileged_urls, *endpoints]:
            canon = canonical_endpoint(url)
            if canon in seen:
                continue
            if url not in self._privileged_urls and not _PRIVILEGED_PATH.search(
                urlsplit(url).path
            ):
                continue
            # A path's name is not a role. Only a page the app links for the primary
            # and does not link for the secondary shows the two hold different roles;
            # a peer second identity (the IDOR one) sees the same navigation, and every
            # page both reached was "an escalation" (Breeze's /dashboard, precision
            # suite 2026-11-22). A route the API definition tags admin is its own basis.
            tagged = url in self._privileged_urls
            candidates = [i for i in self._lower if tagged or canon in offered[i.label]]
            if not candidates:
                continue
            seen.add(canon)
            if len(seen) > _MAX_ENDPOINTS:
                break
            self.pages_tested += 1
            finding = await self._probe(url, prober, candidates)
            if finding is not None:
                findings.append(finding)
        return findings

    @staticmethod
    async def _links(endpoints: list[str], prober: Prober) -> set[str]:
        """Endpoints the app links for this identity across the first pages of the
        crawl."""
        links: set[str] = set()
        for url in list(dict.fromkeys(endpoints))[:_NAV_PAGES]:
            result = await prober.send(ProbeRequest("GET", url))
            tx = result.transaction
            if tx is None or tx.status_code != 200:
                continue
            links |= {canonical_endpoint(urljoin(tx.url, href))
                      for href in _HREF.findall(page_markup(tx))}
        return links

    async def _probe(self, url: str, primary: Prober,
                     candidates: list[Identity]) -> Finding | None:
        # Primary (high-priv) must actually get the privileged page.
        a = await primary.send(ProbeRequest("GET", url))
        if not a.ok or a.transaction is None or a.transaction.status_code != 200:
            return None
        if len(a.transaction.text) < _MIN_BODY:
            return None
        if refusal_in_page(a.transaction):
            # The primary was refused too, in words, with a 200 ("Only owners and admins
            # can …"): it holds no privilege here for the secondary to escalate to. Two
            # such refusals were seven High findings on a Next.js app.
            return None
        reached: list[tuple[Identity, object]] = []
        shell_ruled_out = False
        for other in candidates:
            # The lower-privilege identity requests the same privileged endpoint.
            b = await other.prober.send(ProbeRequest("GET", url))
            if not b.ok or b.transaction is None or b.transaction.status_code != 200:
                continue  # correctly denied → no escalation
            if refusal_in_page(b.transaction):
                continue  # denied with a 200 page that says so
            if not all_application(a.transaction, b.transaction):
                continue  # a challenge or block page served to both is not the resource
            if not shell_ruled_out:
                shell = await _catch_all(url, primary, self._catch_all_cache)
                if shell is not None and same_page(a.transaction, shell):
                    # The "privileged page" is the single-page app's shell, which every
                    # path and every identity gets. The real authorization happens in
                    # the API calls the shell makes; equal shells say nothing about them.
                    return None
                shell_ruled_out = True
            if _ratio(a.transaction.text[:20000], b.transaction.text[:20000]) < _SAME:
                continue  # different content → not the same privileged resource
            reached.append((other, b.transaction))
        if not reached:
            return None
        labels = [r[0].label for r in reached]
        who = ("low-privilege identity" if labels == [SECOND_IDENTITY] else joined(labels))

        return Finding(
            check_id=self.check_id,
            title=f"Vertical privilege escalation — {who} reached a privileged endpoint",
            severity=self.severity,
            confidence=0.7,
            cwe=self.cwe,
            cvss=self.cvss,
            target_url=url,
            location="path",
            method="GET",
            owasp=self.owasp,
            evidence={
                "note": "The application links this endpoint for the primary session "
                "and not for the second identity, yet the second identity retrieved the "
                "same content when it requested it directly. Confirm the endpoint is "
                "genuinely restricted to higher privilege.",
                "privileged_path_heuristic": urlsplit(url).path,
                "verification": "Confirm with the application owner that this "
                "endpoint is restricted to a higher role than the secondary "
                "identity holds; only then is equal content an escalation.",
                "identities": [{"label": r[0].label, "level": r[0].level} for r in reached],
            },
            remediation=(
                "Enforce function-level authorization server-side on every privileged "
                "endpoint — check the caller's role/permission, not only that they are "
                "authenticated."
            ),
            transaction=reached[0][1],
            # Heuristic: "privileged" is inferred from the path, not from the app's
            # role model. Two identities seeing the same page proves nothing if
            # the page is public to both.
            verified=False,
        )
