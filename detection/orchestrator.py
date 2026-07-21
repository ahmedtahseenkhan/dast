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

from urllib.parse import urlsplit

from scanner.inputs import InjectableInput, canonical_endpoint
from scanner.transport import Prober, ProbeRequest, ScanStopped

from .checks import (
    ActiveCheck,
    CachePoisoningCheck,
    CommandInjectionCheck,
    CorsCheck,
    CrlfInjectionCheck,
    CspAnalysisCheck,
    CsrfCheck,
    DefaultCredentialsCheck,
    DeserializationCheck,
    DomRenderer,
    DomXssCheck,
    ErrorMessageDisclosureCheck,
    FileUploadCheck,
    FlowCheck,
    GraphqlIntrospectionCheck,
    HostHeaderCheck,
    IdorCheck,
    InsecureTransportCheck,
    InternalIpDisclosureCheck,
    JwtFlawsCheck,
    KnownComponentsCheck,
    LdapInjectionCheck,
    LegacyHeadersCheck,
    NoSqlInjectionCheck,
    OobCommandInjectionCheck,
    OobSqlInjectionCheck,
    OpenRedirectCheck,
    PassiveCheck,
    PathDisclosureCheck,
    PathTraversalCheck,
    PhpInfoDisclosureCheck,
    ReflectedXssCheck,
    SecretInUrlCheck,
    SecurityHeadersCheck,
    SensitiveFilesCheck,
    ServerBannerCheck,
    SiteCheck,
    SqlInjectionCheck,
    SriCheck,
    SsrfCheck,
    SstiCheck,
    StoredXssCheck,
    SubdomainTakeoverCheck,
    UserEnumerationCheck,
    WeakLockoutCheck,
    XPathInjectionCheck,
    XxeCheck,
)
from .engine import Finding, Severity

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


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

    async def run(
        self,
        prober: Prober,
        inputs: list[InjectableInput],
        endpoints: list[str],
    ) -> list[Finding]:
        # Passes append to a shared list so a mid-scan stop (ScanStopped from a
        # governed prober — time limit / budget / cancel) still returns everything
        # found up to that point.
        findings: list[Finding] = []
        try:
            await self._passive_pass(prober, endpoints, findings)
            await self._active_pass(prober, inputs, findings)
            await self._flow_pass(prober, inputs, endpoints, findings)
            await self._site_pass(prober, endpoints, findings)
        except ScanStopped:
            pass
        return self._finalize(findings)

    async def _site_pass(
        self, prober: Prober, endpoints: list[str], findings: list[Finding]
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
                findings.extend(await check.scan(host_root, host_endpoints, prober))

    async def _passive_pass(
        self, prober: Prober, endpoints: list[str], findings: list[Finding]
    ) -> None:
        seen: set[str] = set()
        for url in endpoints:
            endpoint = canonical_endpoint(url)
            if endpoint in seen:
                continue
            seen.add(endpoint)
            result = await prober.send(ProbeRequest("GET", endpoint, marker="passive-baseline"))
            if not result.ok or result.transaction is None:
                continue
            for check in self._passive:
                if check.applies_to_endpoint(endpoint):
                    findings.extend(check.inspect(result.transaction))

    async def _active_pass(
        self, prober: Prober, inputs: list[InjectableInput], findings: list[Finding]
    ) -> None:
        for inp in inputs:
            for check in self._active:
                if check.applies_to(inp):
                    findings.extend(await check.run(inp, prober))

    async def _flow_pass(
        self, prober: Prober, inputs: list[InjectableInput], endpoints: list[str],
        findings: list[Finding],
    ) -> None:
        for check in self._flow:
            findings.extend(await check.run(inputs, endpoints, prober))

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
        OpenRedirectCheck(),
        FileUploadCheck(),
    ]
    if oast is not None:
        active.append(SsrfCheck(oast))
        active.append(OobCommandInjectionCheck(oast))
        active.append(OobSqlInjectionCheck(oast))
    site_checks: list[SiteCheck] = [
        SensitiveFilesCheck(),
        CorsCheck(),
        HostHeaderCheck(),
        SubdomainTakeoverCheck(),
        CachePoisoningCheck(),
        UserEnumerationCheck(),
        GraphqlIntrospectionCheck(),
    ]
    if allow_destructive:
        site_checks.append(DefaultCredentialsCheck())
        site_checks.append(WeakLockoutCheck())
    return LocalDetectionEngine(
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
            InsecureTransportCheck(),
            SecretInUrlCheck(),
            CsrfCheck(),
            JwtFlawsCheck(),
            DeserializationCheck(),
            LegacyHeadersCheck(),
            KnownComponentsCheck(),
        ],
        site_checks=site_checks,
        flow_checks=[
            StoredXssCheck(),
            XxeCheck(oast),
            IdorCheck(idor_secondary),
            DomXssCheck(dom_renderer),
        ],
    )
