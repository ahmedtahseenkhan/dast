"""LocalDetectionEngine — runs the check catalog over discovered inputs/endpoints.

This is the concrete, in-process implementation of the :class:`DetectionEngine`
facade. It owns the check registry and the pass structure:

  1. **Passive pass** — fetch each unique endpoint once and run passive checks on
     the response (security headers, cookies, disclosure).
  2. **Active pass** — for each injectable input, run every applicable active check;
     each check does its own detection + verification via the scope-guarded Prober.
  3. **Flow pass** — checks that span inputs and pages at once (stored XSS: inject
     into inputs, then sweep the crawled pages for the payload surfacing).
  4. **Site pass** — per-host checks (sensitive files, CORS, Host-header validation).

Findings are de-duplicated by (check, endpoint, param, location) and returned
sorted by severity then confidence. The whole thing is network-free except through
the Prober, so it can later be lifted out to a remote service unchanged.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import replace
from urllib.parse import urlsplit

from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint
from scanner.transport import Prober, ProbeRequest, ScanStopped

from .checks import (
    ActiveCheck,
    ActiveDeserializationCheck,
    ApiDocsExposureCheck,
    ApiRateLimitCheck,
    AspxCookielessXssCheck,
    AuthorizationBypassCheck,
    BusinessLogicNumericCheck,
    CachePoisoningCheck,
    ClientStorageCheck,
    CommandInjectionCheck,
    ContentDiscoveryCheck,
    CorsCheck,
    CrlfInjectionCheck,
    CspAnalysisCheck,
    CsrfCheck,
    CsrfTokenStrengthCheck,
    CssInjectionCheck,
    DefaultCredentialsCheck,
    DeserializationCheck,
    DomRenderer,
    DomXssCheck,
    ErrorMessageDisclosureCheck,
    ExcessiveDataExposureCheck,
    FileUploadCheck,
    FlashContentCheck,
    FlowCheck,
    GraphqlInjectionCheck,
    GraphqlIntrospectionCheck,
    HostHeaderCheck,
    HtmlCommentDisclosureCheck,
    HttpMethodsCheck,
    HttpParameterPollutionCheck,
    IdorCheck,
    InsecureTransportCheck,
    InternalIpDisclosureCheck,
    JsCodeInjectionCheck,
    JwtActiveVerificationCheck,
    JwtFlawsCheck,
    KnownComponentsCheck,
    LdapInjectionCheck,
    LegacyHeadersCheck,
    MailHeaderInjectionCheck,
    MalformedInputCheck,
    MassAssignmentCheck,
    NoSqlInjectionCheck,
    OobCommandInjectionCheck,
    OobSqlInjectionCheck,
    OpenRedirectCheck,
    OtpBruteForceCheck,
    PassiveCheck,
    PasswordPolicyCheck,
    PasswordResetAbuseCheck,
    PathDisclosureCheck,
    PathTraversalCheck,
    PhpCodeInjectionCheck,
    PhpInfoDisclosureCheck,
    PostMessageCheck,
    ReflectedXssCheck,
    RegistrationWeaknessCheck,
    RemoteFileInclusionCheck,
    SecretInUrlCheck,
    SecurityHeadersCheck,
    SensitiveDataExposureCheck,
    SensitiveFilesCheck,
    ServerBannerCheck,
    ServerConfigCheck,
    SessionHygieneCheck,
    SessionTokenQualityCheck,
    SiteCheck,
    SqlInjectionCheck,
    SriCheck,
    SsrfCheck,
    SstiCheck,
    StoredXssCheck,
    SubdomainTakeoverCheck,
    UserEnumerationCheck,
    VerticalPrivEscCheck,
    WeakLockoutCheck,
    XPathInjectionCheck,
    XxeCheck,
)
from .engine import Finding, Severity

_DEFAULT_MAX_HEADER_INPUT_ENDPOINTS = 10


def _max_header_input_endpoints() -> int:
    """How many distinct endpoints may contribute HEADER inputs to the active pass.

    The crawler emits four header inputs (User-Agent, Referer, X-Forwarded-For,
    X-Forwarded-Host) per endpoint for up to 50 endpoints — 200 inputs that most
    checks skip. Capping the endpoints that carry them keeps that from dominating the
    workload (and the progress bar). Overridable via ``DAST_MAX_HEADER_INPUT_ENDPOINTS``;
    a non-integer or negative value falls back to the default, and 0 disables header
    input testing entirely."""
    raw = os.environ.get("DAST_MAX_HEADER_INPUT_ENDPOINTS")
    if raw is None:
        return _DEFAULT_MAX_HEADER_INPUT_ENDPOINTS
    try:
        value = int(raw)
    except ValueError:
        return _DEFAULT_MAX_HEADER_INPUT_ENDPOINTS
    return value if value >= 0 else _DEFAULT_MAX_HEADER_INPUT_ENDPOINTS


def _budgeted_inputs(inputs: list[InjectableInput]) -> list[InjectableInput]:
    """``inputs`` with HEADER inputs kept only for the first N distinct endpoints
    (in discovery order) that carry them; every non-header input is kept as-is.

    N is :func:`_max_header_input_endpoints`. This is the single source of truth the
    active pass and :meth:`LocalDetectionEngine.work_units` both apply, so the
    progress total always matches the work actually done."""
    budget = _max_header_input_endpoints()
    header_endpoints: list[str] = []
    for inp in inputs:
        if inp.location == InputLocation.HEADER:
            endpoint = canonical_endpoint(inp.url)
            if endpoint not in header_endpoints:
                header_endpoints.append(endpoint)
    allowed = set(header_endpoints[:budget])
    return [
        inp
        for inp in inputs
        if inp.location != InputLocation.HEADER or canonical_endpoint(inp.url) in allowed
    ]


_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

#: The **light** scan profile: recon, server-configuration, and passive disclosure —
#: fast and non-intrusive. It deliberately omits the active injection sweeps, the
#: out-of-band and browser tiers, and everything destructive/login-driven, which are
#: the **deep** profile. Referenced by class ``check_id``; a guardrail test asserts
#: every id here is real.
_LIGHT_CHECK_IDS: frozenset[str] = frozenset({
    # passive (cheap header/body inspection)
    "security-headers", "csp-weak-directive", "missing-sri", "legacy-headers",
    "error-message-disclosure", "path-disclosure", "internal-ip-disclosure",
    "server-version-disclosure", "phpinfo-disclosure", "html-comment-disclosure",
    "sensitive-data-exposure", "excessive-data-exposure", "insecure-transport",
    "secret-in-url", "session-hygiene", "missing-csrf-token", "jwt-weakness",
    "insecure-deserialization-exposure", "known-vulnerable-component",
    "flash-content-present",
    # recon / server-configuration site checks (read-only, non-intrusive)
    "sensitive-file-exposure", "cors-misconfiguration", "host-header-validation",
    "subdomain-takeover", "web-cache-poisoning", "graphql-introspection",
    "server-config", "api-docs-exposure", "admin-interface-exposure",
    "static-csrf-token", "aspx-cookieless-xss", "dangerous-http-methods",
    # cheap active
    "open-redirect",
})


def _for_profile(engine: LocalDetectionEngine, profile: str) -> LocalDetectionEngine:
    """Return ``engine`` unchanged for the deep profile, or filtered to the light
    allowlist for the light profile."""
    if profile != "light":
        return engine

    def keep(checks):  # type: ignore[no-untyped-def]
        return [c for c in checks if c.check_id in _LIGHT_CHECK_IDS]

    return LocalDetectionEngine(
        active_checks=keep(engine.active_checks),
        passive_checks=keep(engine.passive_checks),
        site_checks=keep(engine.site_checks),
        flow_checks=keep(engine.flow_checks),
    )


class _Progress:
    """Counts completed work units and forwards them to a caller's callback.

    Wrapping the callback keeps the passes free of ``if on_progress is not None``
    noise, and swallowing callback errors keeps a progress *report* — typically a DB
    write — from ever failing the scan that is reporting it.
    """

    __slots__ = ("_cb", "_total", "_done")

    def __init__(self, cb: Callable[[int, int], None] | None, total: int) -> None:
        self._cb = cb
        self._total = total
        self._done = 0

    def advance(self) -> None:
        self._done += 1
        if self._cb is None:
            return
        try:
            self._cb(self._done, self._total)
        except Exception:  # noqa: BLE001 — progress must never break detection
            pass


_NO_PROGRESS = _Progress(None, 0)


class LocalDetectionEngine:
    def __init__(
        self,
        active_checks: list[ActiveCheck],
        passive_checks: list[PassiveCheck],
        site_checks: list[SiteCheck] | None = None,
        flow_checks: list[FlowCheck] | None = None,
    ) -> None:
        self._active = active_checks
        self._passive = passive_checks
        self._site = site_checks or []
        self._flow = flow_checks or []

    @property
    def active_checks(self) -> list[ActiveCheck]:
        return list(self._active)

    @property
    def passive_checks(self) -> list[PassiveCheck]:
        return list(self._passive)

    @property
    def site_checks(self) -> list[SiteCheck]:
        return list(self._site)

    @property
    def flow_checks(self) -> list[FlowCheck]:
        return list(self._flow)

    def work_units(self, inputs: list[InjectableInput], endpoints: list[str]) -> int:
        """How many progress ticks :meth:`run` will emit for this workload.

        One tick per endpoint baselined, per *applicable* (input, check) pair, per
        flow check and per host examined — the same units ``run`` counts. Counting
        applicable pairs (not raw inputs) makes the bar reflect real work: inputs no
        check accepts — notably the header inputs dropped by the budget, or headers a
        check declines — no longer inflate the total. Callers use this to size a
        progress bar *before* the pass starts, since the active pass is the longest
        stretch of a scan and reporting nothing for its duration reads as a hang.
        """
        unique_endpoints = {canonical_endpoint(url) for url in endpoints}
        hosts = {f"{urlsplit(u).scheme}://{urlsplit(u).netloc}/" for u in endpoints}
        active_pairs = sum(
            1
            for inp in _budgeted_inputs(inputs)
            for check in self._active
            if check.applies_to(inp)
        )
        return (
            len(unique_endpoints)
            + active_pairs
            + len(self._flow)
            + (len(hosts) * len(self._site) if self._site else 0)
        )

    async def run(
        self,
        prober: Prober,
        inputs: list[InjectableInput],
        endpoints: list[str],
        on_progress: Callable[[int, int], None] | None = None,
    ) -> list[Finding]:
        # Passes append to a shared list so a mid-scan stop (ScanStopped from a
        # governed prober — time limit / budget / cancel) still returns everything
        # found up to that point.
        findings: list[Finding] = []
        total = self.work_units(inputs, endpoints) if on_progress is not None else 0
        tick = _Progress(on_progress, total)
        try:
            await self._passive_pass(prober, endpoints, findings, tick)
            await self._active_pass(prober, inputs, findings, tick)
            await self._flow_pass(prober, inputs, endpoints, findings, tick)
            await self._site_pass(prober, endpoints, findings, tick)
        except ScanStopped:
            pass
        return self._finalize(findings)

    @staticmethod
    def _scored(check, produced: list[Finding]) -> list[Finding]:  # type: ignore[no-untyped-def]
        """Stamp the producing check's CVSS metrics onto its findings.

        Only ``ActiveCheck`` goes through ``finding_for_input``; passive, site and
        flow checks build ``Finding`` directly, and requiring ~36 call sites to each
        remember ``cvss=self.cvss`` is a rule that gets broken the first time someone
        adds a check. Stamping here means declaring the class attribute is sufficient.

        A finding that already carries its own metrics keeps them, so a check that
        emits several differently-shaped findings (GraphQL introspection versus query
        batching, say) can still score each one on its own terms.
        """
        metrics = getattr(check, "cvss", None)
        if metrics is None:
            return produced
        return [f if f.cvss is not None else replace(f, cvss=metrics) for f in produced]

    async def _site_pass(
        self, prober: Prober, endpoints: list[str], findings: list[Finding],
        tick: _Progress = _NO_PROGRESS,
    ) -> None:
        if not self._site:
            return
        by_host: dict[str, list[str]] = {}
        for url in endpoints:
            parts = urlsplit(url)
            host_root = f"{parts.scheme}://{parts.netloc}/"
            by_host.setdefault(host_root, []).append(url)
        for host_root, host_endpoints in by_host.items():
            for check in self._site:
                findings.extend(
                    self._scored(check, await check.scan(host_root, host_endpoints, prober))
                )
                tick.advance()

    async def _passive_pass(
        self, prober: Prober, endpoints: list[str], findings: list[Finding],
        tick: _Progress = _NO_PROGRESS,
    ) -> None:
        seen: set[str] = set()
        for url in endpoints:
            endpoint = canonical_endpoint(url)
            if endpoint in seen:
                continue
            seen.add(endpoint)
            result = await prober.send(ProbeRequest("GET", endpoint, marker="passive-baseline"))
            tick.advance()
            if not result.ok or result.transaction is None:
                continue
            for check in self._passive:
                if check.applies_to_endpoint(endpoint):
                    findings.extend(self._scored(check, check.inspect(result.transaction)))

    async def _active_pass(
        self, prober: Prober, inputs: list[InjectableInput], findings: list[Finding],
        tick: _Progress = _NO_PROGRESS,
    ) -> None:
        for inp in _budgeted_inputs(inputs):
            for check in self._active:
                if check.applies_to(inp):
                    findings.extend(self._scored(check, await check.run(inp, prober)))
                    # One tick per applicable pair — the unit ``work_units`` sizes the
                    # bar with. Inputs no check accepts advance nothing (and add nothing
                    # to the total), so the bar tracks real probing work.
                    tick.advance()

    async def _flow_pass(
        self, prober: Prober, inputs: list[InjectableInput], endpoints: list[str],
        findings: list[Finding], tick: _Progress = _NO_PROGRESS,
    ) -> None:
        for check in self._flow:
            findings.extend(self._scored(check, await check.run(inputs, endpoints, prober)))
            tick.advance()

    def _finalize(self, findings: list[Finding]) -> list[Finding]:
        deduped: dict[tuple[str, str, str, str], Finding] = {}
        for f in findings:
            key = f.dedup_key
            existing = deduped.get(key)
            if existing is None or f.confidence > existing.confidence:
                deduped[key] = f
        return sorted(
            deduped.values(),
            key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), -f.confidence),
        )


def build_default_engine(  # type: ignore[no-untyped-def]
    oast=None,
    idor_secondary: Prober | None = None,
    dom_renderer: DomRenderer | None = None,
    allow_destructive: bool = False,
    profile: str = "deep",
) -> LocalDetectionEngine:
    """The default check catalog.

    ``oast`` enables the out-of-band checks (SSRF, blind cmdi, blind SQLi, blind XXE).
    ``idor_secondary`` — a prober authenticated as a *second* identity — enables the
    IDOR/BOLA differential. ``dom_renderer`` — a browser renderer — enables DOM XSS.
    Each is omitted when its collaborator is absent.

    ``allow_destructive`` — when True, adds the DESTRUCTIVE checks (default-credential
    login attempts, login-lockout bursting). They are excluded by default because they
    send real logins that can lock accounts or authenticate; a scan must opt in and the
    opt-in is audit-logged upstream."""
    active: list[ActiveCheck] = [
        SqlInjectionCheck(),
        NoSqlInjectionCheck(),
        XPathInjectionCheck(),
        LdapInjectionCheck(),
        CrlfInjectionCheck(),
        ReflectedXssCheck(),
        CommandInjectionCheck(),
        PathTraversalCheck(),
        SstiCheck(),
        PhpCodeInjectionCheck(),
        JsCodeInjectionCheck(),
        HttpParameterPollutionCheck(),
        OpenRedirectCheck(),
        FileUploadCheck(),
        ActiveDeserializationCheck(),
        CssInjectionCheck(),
        MailHeaderInjectionCheck(),
        MalformedInputCheck(),
        JwtActiveVerificationCheck(),
    ]
    if oast is not None:
        active.append(SsrfCheck(oast))
        active.append(OobCommandInjectionCheck(oast))
        active.append(OobSqlInjectionCheck(oast))
        active.append(RemoteFileInclusionCheck(oast))
    if allow_destructive:
        # Sends tampered money/quantity values that can create real transactions.
        active.append(BusinessLogicNumericCheck())
    site_checks: list[SiteCheck] = [
        SensitiveFilesCheck(),
        CorsCheck(),
        HostHeaderCheck(),
        SubdomainTakeoverCheck(),
        CachePoisoningCheck(),
        UserEnumerationCheck(),
        GraphqlIntrospectionCheck(),
        GraphqlInjectionCheck(),
        ServerConfigCheck(),
        ApiDocsExposureCheck(),
        ContentDiscoveryCheck(),
        CsrfTokenStrengthCheck(),
        AspxCookielessXssCheck(),
        HttpMethodsCheck(),
        SessionTokenQualityCheck(),
    ]
    if allow_destructive:
        site_checks.append(DefaultCredentialsCheck())
        site_checks.append(WeakLockoutCheck())
        site_checks.append(ApiRateLimitCheck())
        site_checks.append(OtpBruteForceCheck())
        site_checks.append(RegistrationWeaknessCheck())
        site_checks.append(PasswordPolicyCheck())
        site_checks.append(PasswordResetAbuseCheck())
    engine = LocalDetectionEngine(
        active_checks=active,
        passive_checks=[
            SecurityHeadersCheck(),
            CspAnalysisCheck(),
            SriCheck(),
            ErrorMessageDisclosureCheck(),
            PathDisclosureCheck(),
            InternalIpDisclosureCheck(),
            ServerBannerCheck(),
            PhpInfoDisclosureCheck(),
            HtmlCommentDisclosureCheck(),
            SensitiveDataExposureCheck(),
            ExcessiveDataExposureCheck(),
            InsecureTransportCheck(),
            SecretInUrlCheck(),
            SessionHygieneCheck(),
            CsrfCheck(),
            JwtFlawsCheck(),
            DeserializationCheck(),
            LegacyHeadersCheck(),
            KnownComponentsCheck(),
            FlashContentCheck(),
        ],
        site_checks=site_checks,
        flow_checks=[
            StoredXssCheck(),
            XxeCheck(oast),
            IdorCheck(idor_secondary),
            AuthorizationBypassCheck(),
            VerticalPrivEscCheck(idor_secondary),
            DomXssCheck(dom_renderer),
            ClientStorageCheck(dom_renderer),
            PostMessageCheck(dom_renderer),
            MassAssignmentCheck(),
        ],
    )
    return _for_profile(engine, profile)
