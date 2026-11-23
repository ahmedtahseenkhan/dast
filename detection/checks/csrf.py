"""Passive check: forms that change state without an anti-CSRF token (CWE-352).

Conservative by design. We only look at POST forms (state-changing) and flag those
that carry no recognizable anti-CSRF token field. The "has a token" test uses broad
name matching so a form using *any* token-ish hidden field is NOT flagged — that
keeps false positives down at the cost of missing header/SameSite-only defenses,
which are invisible to a passive HTML read (noted in the evidence).
"""

from __future__ import annotations

import re

from scanner.inputs import canonical_endpoint
from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..cvss import CSRF, UNCONFIRMED_CSRF
from ..engine import Finding, Severity
from ._reader_text import page_markup
from .base import PassiveCheck, SiteCheck

_FORM = re.compile(r"<form\b.*?</form>", re.IGNORECASE | re.DOTALL)
_METHOD_POST = re.compile(r"""\bmethod\s*=\s*['"]?post""", re.IGNORECASE)
_INPUT_NAME = re.compile(r"""<input\b[^>]*\bname\s*=\s*['"]?([^'"\s>]+)""", re.IGNORECASE)
_ACTION = re.compile(r"""<form\b[^>]*\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""",
                     re.IGNORECASE)
#: Forms a framework defends without a field in the form: it rejects a cross-site
#: submission by its Origin header. Next.js server actions (a hidden
#: ``$ACTION_ID_…``/``$ACTION_REF_…`` field) since Next.js 14; SvelteKit form actions
#: (``action="?/name"``, ``csrf.checkOrigin`` on by default). A Next.js app's sidebar
#: Sign-out action was reported as a CSRF gap on all 19 pages it appears on; sent from
#: a foreign site it answered "Invalid Server Actions request".
_FRAMEWORK_FIELD = re.compile(r"^\$ACTION_(?:ID|REF)_", re.IGNORECASE)
# Broad: any hidden field whose name hints at a CSRF/one-time token counts as defended.
_TOKEN_HINT = re.compile(
    r"csrf|xsrf|token|nonce|authenticity|verification|__requestverification|_token|antiforgery",
    re.IGNORECASE,
)
# Capture a hidden anti-CSRF field's *value* so we can judge whether it actually varies.
_TOKEN_FIELD = re.compile(
    r"""<input\b[^>]*\bname\s*=\s*['"]?"""
    r"""(csrf[\w-]*|xsrf[\w-]*|[\w-]*_token|authenticity_token|__RequestVerificationToken)"""
    r"""['"]?[^>]*\bvalue\s*=\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)


class CsrfCheck(PassiveCheck):
    check_id = "missing-csrf-token"
    name = "Form without anti-CSRF token"
    cwe = "CWE-352"
    owasp = "A01:2021 Broken Access Control"
    severity = Severity.LOW
    cvss = UNCONFIRMED_CSRF

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        """One finding per unprotected POST form, its action and fields as the subject:
        the same form on every page (a layout's Sign-out button) is one finding listing
        those pages (detection/aggregation.py, HOST_LEVEL), not one per page."""
        if "html" not in tx.response_headers.get("content-type", "html").lower():
            return []
        forms: dict[str, None] = {}
        # Comments stripped: a <form> inside an HTML comment is not rendered, so it is
        # not a real form a browser would submit.
        for form in _FORM.findall(page_markup(tx)):
            if not _METHOD_POST.search(form):
                continue
            names = _INPUT_NAME.findall(form)
            if any(_TOKEN_HINT.search(n) for n in names):
                continue
            action = _form_action(form)
            if any(_FRAMEWORK_FIELD.match(n) for n in names) or action.startswith("?/"):
                continue  # the framework checks the Origin of every submission
            fields = ", ".join(sorted({n for n in names})) or "no named fields"
            forms.setdefault(f"POST {action or '(this page)'} [{fields}]")
        return [self._finding(tx, form) for form in forms]

    def _finding(self, tx: HttpTransaction, form: str) -> Finding:
        return (
            Finding(
                check_id=self.check_id,
                title="Form submits state-changing request without an anti-CSRF token",
                severity=Severity.LOW,
                confidence=0.5,
                cwe=self.cwe,
                target_url=tx.url,
                location="body",
                method=tx.method,
                owasp=self.owasp,
                subject=form.lower(),
                evidence={
                    "form": form,
                    "note": (
                        "Passive read: a token delivered via header/JS or a SameSite "
                        "cookie defense would not be visible here. Confirm manually."
                    ),
                    "verification": "Submit the form from a foreign origin without any "
                    "token and confirm the server accepts the state change.",
                },
                remediation=(
                    "Protect state-changing requests with a per-session, per-request "
                    "anti-CSRF token validated server-side, and/or set SameSite=Lax|Strict "
                    "on session cookies."
                ),
                verified=False,  # absence of a field is not absence of a defense
            )
        )


def _form_action(form: str) -> str:
    m = _ACTION.search(form)
    return next((g for g in m.groups() if g is not None), "").strip() if m else ""


class CsrfTokenStrengthCheck(SiteCheck):
    """Active (but non-mutating) CSRF check: a form's anti-CSRF token is only a defense
    if it is bound to the user's session. This fetches a token-bearing page from **two
    independent sessions** and reports when the token is byte-identical across them — a
    global/static token an attacker can embed, no better than having none.

    It needs a *fresh-session* prober (``FreshSessionProber``): one token per session
    is the correct synchronizer-token shape (Laravel, Django, Rails), so two reads
    inside one reused session are identical by design and prove nothing — reporting
    that was the shaheenom.com false positive (11 Medium). Without a fresh-session
    prober the check cannot tell the two apart, so it stays silent. Only GETs are sent.
    """

    check_id = "static-csrf-token"
    name = "Static / predictable anti-CSRF token"
    cwe = "CWE-352"
    owasp = "A01:2021 Broken Access Control"
    severity = Severity.MEDIUM
    cvss = CSRF

    _MAX_PAGES = 12

    def __init__(self, fresh_prober: Prober | None = None) -> None:
        # A prober that starts each request from a new session, so the server issues a
        # fresh token per fetch; a per-session token then differs between fetches.
        self._fresh = fresh_prober

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        if self._fresh is None:
            return []  # can't distinguish a per-session token from a global one
        findings: list[Finding] = []
        seen: set[str] = set()
        for url in endpoints[: self._MAX_PAGES]:
            endpoint = canonical_endpoint(url)
            if endpoint in seen:
                continue
            seen.add(endpoint)
            finding = await self._probe(url)
            if finding is not None:
                findings.append(finding)
        return findings

    async def _probe(self, url: str) -> Finding | None:
        assert self._fresh is not None
        first = await self._fresh.send(ProbeRequest("GET", url))
        if not first.ok or first.transaction is None:
            return None
        tokens1 = dict(_TOKEN_FIELD.findall(page_markup(first.transaction)))
        if not tokens1:
            return None  # no anti-CSRF token field on this page
        # A second brand-new session: a correct per-session token is re-minted here, so
        # it differs; only a global/static token repeats.
        second = await self._fresh.send(ProbeRequest("GET", url))
        if not second.ok or second.transaction is None:
            return None
        tokens2 = dict(_TOKEN_FIELD.findall(page_markup(second.transaction)))
        static = [
            name for name, val in tokens1.items()
            if name in tokens2 and tokens2[name] == val and len(val) >= 6
        ]
        if not static:
            return None
        return Finding(
            check_id=self.check_id,
            title="Anti-CSRF token is static across sessions",
            severity=Severity.MEDIUM,
            confidence=0.7,
            cwe=self.cwe,
            cvss=CSRF,
            target_url=url,
            location="body",
            method="GET",
            owasp=self.owasp,
            evidence={
                "static_token_fields": static,
                "note": "The same token value was served to two independent sessions, "
                "so the token is not bound to the session. A global/static token can be "
                "embedded by an attacker, so it does not prevent CSRF. (A token that is "
                "merely constant within one session is the correct per-session shape and "
                "is not reported.)",
            },
            remediation=(
                "Issue a fresh, unpredictable anti-CSRF token per session (ideally per "
                "request), bind it to the user session, and validate it server-side on "
                "every state-changing request."
            ),
            transaction=second.transaction,
            verified=True,  # the identical token value was observed across two sessions
        )
