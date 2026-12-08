"""LocalDetectionEngine — runs the check catalog over discovered inputs/endpoints.

This is the concrete, in-process implementation of the :class:`DetectionEngine`
facade. It owns the check registry and the pass structure, in the order they run
(detection/passes.py has why, and how they share a deadline):

  1. **Passive pass** — fetch each unique endpoint once and run passive checks on
     the response (security headers, cookies, disclosure).
  2. **Site pass** — per-host checks (sensitive files, CORS, Host-header validation).
  3. **Flow pass** — checks that span inputs and pages at once (stored XSS: inject
     into inputs, then sweep the crawled pages for the payload surfacing).
  4. **Active pass** — for each injectable input, run every applicable active check;
     each check does its own detection + verification via the scope-guarded Prober.
     Several (input, check) units run side by side, within the HTTP engine's own
     pacing and concurrency caps (``_turn_wide``, detection/wire.py); a check that
     reads response times gets the wire to itself.
  5. **Account pass** — the site checks that send bursts of logins or create
     accounts, last, because they can lock the scan's account or trip a limiter.

Findings are de-duplicated by (check, endpoint, param, location) and returned
sorted by severity then confidence. The whole thing is network-free except through
the Prober, so it can later be lifted out to a remote service unchanged.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from functools import partial
from typing import Any
from urllib.parse import urlsplit

from scanner.importers import Operation
from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint, route_shape
from scanner.transport import Prober, ProbeRequest, ScanStopped

from .aggregation import normalize
from .attack import SCAN_UNCHANGED
from .attack import current as current_attack
from .checks import (
    ActiveCheck,
    ActiveDeserializationCheck,
    ApiAuthNotEnforcedCheck,
    ApiDocsExposureCheck,
    ApiPaginationLimitCheck,
    ApiRateLimitCheck,
    ApiReadOnlyWriteCheck,
    ApiServerErrorCheck,
    ApiVersionSiblingCheck,
    AspxCookielessXssCheck,
    AuthorizationBypassCheck,
    BusinessLogicNumericCheck,
    BusinessLogicReuseCheck,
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
    DependencyCheck,
    DeserializationCheck,
    DomRenderer,
    DomXssCheck,
    ErrorMessageDisclosureCheck,
    ExcessiveDataExposureCheck,
    FileUploadCheck,
    FlashContentCheck,
    FlowCheck,
    GraphqlDepthLimitCheck,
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
    LlmAppCheck,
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
    SecretInLinkCheck,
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
from .checks._oob import LateCallbacks, reconcile_oob
from .engine import Finding, RiskClass, Severity
from .passes import (
    ACCOUNT,
    ACTIVE,
    FLOW,
    ORDER,
    PASSIVE,
    SITE,
    PassClock,
    PassPlan,
    PassRecord,
    PassTimeUp,
    endpoint_order_key,
    now,
    ordered_endpoints,
    ordered_inputs,
)
from .responder import is_application
from .retry import RetryingProber, ThrottleStats
from .wire import GatedProber, WireGate, active_concurrency

_DEFAULT_MAX_HEADER_INPUT_ENDPOINTS = 10


def _oast_sweep_wait() -> float:
    """Seconds the end-of-scan sweep waits for late OOB callbacks
    (``DAST_OAST_SWEEP_WAIT_SECONDS``, default 5)."""
    try:
        return max(0.0, float(os.environ.get("DAST_OAST_SWEEP_WAIT_SECONDS", "") or 5))
    except ValueError:
        return 5.0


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


#: How many inputs of one route the active pass tests. 0, the default, tests every
#: one. Sampling is opt-in (``DAST_ROUTE_INPUT_SAMPLES=2`` matches the crawler's two
#: pages per template) because no test target on hand has the route shape it acts
#: on — a slug after an identifier — so its effect on detection is reasoned, not
#: measured, and the owner chose coverage over time until it is (2026-11-30).
_DEFAULT_ROUTE_INPUT_SAMPLES = 0


def _route_input_samples() -> int:
    """How many inputs of one route (same method, location, name and
    :func:`~scanner.inputs.route_shape`) are tested. ``DAST_ROUTE_INPUT_SAMPLES``
    sets it; 0 (the default) tests every one."""
    raw = os.environ.get("DAST_ROUTE_INPUT_SAMPLES")
    try:
        value = int(raw) if raw is not None else _DEFAULT_ROUTE_INPUT_SAMPLES
    except ValueError:
        return _DEFAULT_ROUTE_INPUT_SAMPLES
    return value if value >= 0 else _DEFAULT_ROUTE_INPUT_SAMPLES


#: Left-out inputs recorded by key for the diff (reports/comparability.py); a site with
#: more is reported by count, and the diff then trusts no input-level "fixed" past it.
_MAX_LEFT_OUT_KEYS = 5000


@dataclass
class InputPlan:
    """What the active pass attacks of the discovered inputs, and what it left out and
    why — each count reported in the scan's result."""

    kept: list[InjectableInput]
    over_header: int = 0
    route_repeats: int = 0
    location_skipped: int = 0
    page_capped: int = 0
    #: Inputs on pages a changed-pages-only scan found unchanged (detection/attack.py),
    #: and those pages. Recorded by page, not by input key: nearly every input of a
    #: large site can be one, and the key list below is capped.
    unchanged: int = 0
    unchanged_pages: set[str] = field(default_factory=set)
    #: Inputs on unchanged pages attacked all the same: the compared scan never tested
    #: them (``Unchanged.attack_anyway``) and nothing else left them out.
    unchanged_untested: int = 0
    #: (canonical endpoint, location, name) of every input left out, up to a cap.
    left_out: list[tuple[str, str, str]] = field(default_factory=list)
    left_out_overflow: bool = False

    def skip(self, inp: InjectableInput) -> None:
        if len(self.left_out) < _MAX_LEFT_OUT_KEYS:
            self.left_out.append((canonical_endpoint(inp.url), str(inp.location), inp.name))
        else:
            self.left_out_overflow = True


def _plan_inputs(inputs: list[InjectableInput]) -> InputPlan:
    """The inputs the active pass attacks.

    Four limits, each counted so the report can say what was left out and why. The
    scan policy's attack settings (detection/attack.py) set them; without those, only
    the deployment's header budget applies, as before:

    * locations — inputs of a location the policy does not attack are skipped;
    * HEADER inputs are kept only for the first N distinct endpoints that carry them,
      in canonical order (shallow paths first, so the same N on every run of the same
      site, whatever order the browser saw them in). N is the policy's
      ``header_endpoints``, else :func:`_max_header_input_endpoints`;
    * route sampling — when set (the policy's ``route_samples``, else
      ``DAST_ROUTE_INPUT_SAMPLES``), every other input is kept for the first that many
      instances of its route. Thirty author pages of one news site are one handler;
      testing each sent the whole payload set to the same code thirty times, and on a
      site that rate-limits that is hours (client engagement, 2026-11-30) — but the
      same shape *could* dispatch to different code, so the cut is the operator's
      call, not the default;
    * per page — at most ``max_inputs_per_page`` inputs of one method and endpoint, in
      the order the crawl found them.

    The single source of truth the active pass and
    :meth:`LocalDetectionEngine.work_units` both apply, so the progress total always
    matches the work actually done."""
    attack = current_attack()
    plan = InputPlan(kept=[])
    unchanged = SCAN_UNCHANGED.get()
    wanted = attack.locations if attack is not None else None

    budget = (attack.header_endpoints if attack is not None and attack.header_endpoints
              is not None else _max_header_input_endpoints())
    header_endpoints: list[str] = []
    for inp in inputs:
        if inp.location == InputLocation.HEADER:
            endpoint = canonical_endpoint(inp.url)
            if endpoint not in header_endpoints:
                header_endpoints.append(endpoint)
    allowed = set(sorted(header_endpoints, key=endpoint_order_key)[:budget])

    samples = (attack.route_samples if attack is not None and attack.route_samples
               is not None else _route_input_samples())
    chosen: set[int] = set()
    if samples:
        by_route: dict[tuple[str, str, str, str], list[int]] = {}
        for index, inp in enumerate(inputs):
            if inp.location != InputLocation.HEADER:
                key = (inp.method.upper(), str(inp.location), inp.name, route_shape(inp.url))
                by_route.setdefault(key, []).append(index)
        for indexes in by_route.values():
            ordered = sorted(indexes, key=lambda i: (endpoint_order_key(inputs[i].url), i))
            chosen.update(ordered[:samples])

    per_page_limit = attack.max_inputs_per_page if attack is not None else None
    per_page: dict[tuple[str, str], int] = {}
    for index, inp in enumerate(inputs):
        on_unchanged_page = False
        if unchanged is not None:
            if unchanged.skips(inp):
                plan.unchanged += 1
                plan.unchanged_pages.add(canonical_endpoint(inp.url))
                continue
            on_unchanged_page = canonical_endpoint(inp.url) in unchanged.pages
        if wanted is not None and str(inp.location) not in wanted:
            plan.location_skipped += 1
            plan.skip(inp)
            continue
        if inp.location == InputLocation.HEADER:
            if canonical_endpoint(inp.url) not in allowed:
                plan.over_header += 1
                plan.skip(inp)
                continue
        elif samples and index not in chosen:
            plan.route_repeats += 1
            plan.skip(inp)
            continue
        if per_page_limit is not None:
            page = (inp.method.upper(), canonical_endpoint(inp.url))
            if per_page.get(page, 0) >= per_page_limit:
                plan.page_capped += 1
                plan.skip(inp)
                continue
            per_page[page] = per_page.get(page, 0) + 1
        plan.kept.append(inp)
        plan.unchanged_untested += on_unchanged_page
    return plan


def _budget(
    inputs: list[InjectableInput],
) -> tuple[list[InjectableInput], int, int]:
    """``(kept, over_header_limit, route_repeats)`` of :func:`_plan_inputs`."""
    plan = _plan_inputs(inputs)
    return plan.kept, plan.over_header, plan.route_repeats


def _budgeted_inputs(inputs: list[InjectableInput]) -> list[InjectableInput]:
    """The inputs the active pass tests (see :func:`_budget`)."""
    return _budget(inputs)[0]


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
    "security-headers", "csp-weak-directive", "missing-sri",
    "error-message-disclosure", "path-disclosure", "internal-ip-disclosure",
    "server-version-disclosure", "phpinfo-disclosure", "html-comment-disclosure",
    "sensitive-data-exposure", "excessive-data-exposure", "insecure-transport",
    "api-server-error",
    "secret-in-url", "session-hygiene", "missing-csrf-token", "jwt-weakness",
    "insecure-deserialization-exposure", "known-vulnerable-component",
    "dependency-analysis",
    "flash-content-present",
    # recon / server-configuration site checks (read-only, non-intrusive)
    "sensitive-file-exposure", "cors-misconfiguration", "host-header-validation",
    "subdomain-takeover", "web-cache-poisoning", "graphql-introspection",
    "server-config", "api-docs-exposure", "admin-interface-exposure",
    "static-csrf-token", "aspx-cookieless-xss", "dangerous-http-methods",
    # cheap active
    "open-redirect",
})


#: Checks that are keyed on HTML constructs and can only ever cost requests on a
#: JSON/REST API: a rendered DOM, a <form>, a <script> tag, an HTML comment. This is
#: an *exclude* list, not an allowlist, so a check added later runs against APIs by
#: default — the failure mode of forgetting to add one is a slower scan, whereas
#: forgetting to add it to an allowlist is a vulnerability nobody looks for.
#:
#: Deliberately NOT excluded:
#:   * ``reflected-xss`` — it only reports when the marker lands in an *HTML* context,
#:     so it self-suppresses on JSON, and an API that renders an HTML error page can
#:     genuinely reflect.
#:   * ``security-headers`` — it also emits ``insecure-cookie``, which matters for a
#:     cookie-authenticated API.
#:   * the host-level recon checks (``sensitive-file-exposure``, ``server-config``,
#:     ``content-discovery``, ``admin-interface-exposure``) — an exposed ``.env`` or a
#:     directory listing beside an API base URL is as real as it is beside a website.
_API_EXCLUDED_CHECK_IDS: frozenset[str] = frozenset({
    # Need a browser / rendered DOM.
    "dom-xss", "sensitive-data-in-client-storage", "postmessage-no-origin-validation",
    # Need HTML pages for the payload to resurface on.
    "stored-xss",
    # <form> concepts: an API has no form to carry a token.
    "missing-csrf-token", "static-csrf-token",
    # HTML document constructs.
    "missing-sri", "csp-weak-directive", "html-comment-disclosure",
    "flash-content-present", "aspx-cookieless-xss",
    # Multipart form-upload flows; API bodies are not imported as file parts (yet).
    "file-upload",
})


#: Checks that only make sense when a definition describes the target, and that would
#: change what every existing web scan reports if they ran everywhere. ``api-server-error``
#: reads "the endpoint failed on its own documented request" — a statement that needs a
#: document. On a crawl it would just re-report every broken page as a new finding.
_API_ONLY_CHECK_IDS: frozenset[str] = frozenset({
    "api-server-error", "api-version-sibling-reachable",
})


def _for_profile(
    engine: LocalDetectionEngine, profile: str, site_type: str = "web",
    policy_checks: frozenset[str] | None = None,
) -> LocalDetectionEngine:
    """Narrow the catalog to what this scan should run.

    Two independent axes, applied in order:

    * ``policy_checks`` — the check ids the scan's policy enables (api/policies.py),
      when given. Otherwise ``profile``: "light" keeps only the cheap, non-intrusive
      allowlist; "deep" keeps everything. A policy only narrows: a check it names
      still needs its collaborator (OAST, browser, destructive opt-in) to be built.
    * ``site_type`` — "api" additionally drops the checks that only make sense
      against HTML, and is the only thing that enables the API-only checks. This is
      what ZAP means by a scan "tuned for APIs": the point is not that XSS is
      impossible on an API, it is that spending the request budget looking for a
      ``<form>`` that cannot exist buys nothing.

    They compose: a light API scan is the light allowlist minus the HTML-only checks.
    """
    light = profile == "light" and policy_checks is None
    api = site_type == "api"

    def keep(checks):  # type: ignore[no-untyped-def]
        return [
            c for c in checks
            if (policy_checks is None or c.check_id in policy_checks)
            and (not light or c.check_id in _LIGHT_CHECK_IDS)
            and (not api or c.check_id not in _API_EXCLUDED_CHECK_IDS)
            and (api or c.check_id not in _API_ONLY_CHECK_IDS)
        ]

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
        #: Probes a rate limiter refused: retried once, and the ones still refused
        #: counted per check. Reset on every ``run``; read by the scan's report.
        self.throttle_stats = ThrottleStats()
        #: Why ``run`` ended before every pass finished (the scan's own limit, or
        #: its time running out), or None. Reset on every ``run``.
        self.stopped_reason: str | None = None
        self._collected: list[Finding] = []
        self._records: dict[str, PassRecord] = {}
        self._input_last_unit: list[int] = []
        self._inputs_capped = 0
        self._inputs_route_repeats = 0
        self._input_plan: InputPlan | None = None
        #: Findings the end-of-scan OOB sweep attributed (late callbacks).
        self.late_callbacks = 0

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
        *,
        deadline: float | None = None,
    ) -> list[Finding]:
        """Run every pass over ``inputs`` and ``endpoints``.

        ``deadline`` is the scan's deadline on the event-loop clock (the one its
        governed prober stops at). With it, the passes share the time as
        detection/passes.py describes and the engine leaves a reserve for
        re-verification; without it they simply run in order. A stop (the scan's
        deadline, budget or a cancel) returns everything found up to that point, and
        :meth:`pass_report` says how far each pass got.
        """
        findings: list[Finding] = []
        self._collected = findings
        self.stopped_reason = None
        self.throttle_stats = ThrottleStats()
        inputs = ordered_inputs(inputs)
        endpoints = ordered_endpoints(endpoints)
        total = self.work_units(inputs, endpoints) if on_progress is not None else 0
        tick = _Progress(on_progress, total)
        clock = PassClock(prober)
        retrying = RetryingProber(clock, self.throttle_stats)
        units = self._units(retrying, inputs, endpoints)
        self._records = {name: PassRecord(name, len(u)) for name, u in units.items()}
        plan = PassPlan(deadline, has_account=bool(units[ACCOUNT]))
        try:
            for name in ORDER:
                await self._turn(name, units[name], clock, plan.first_turn(name),
                                 prober, findings, tick)
            for name in ORDER:  # catch-up: resume what yielded its share
                await self._turn(name, units[name], clock, plan.catch_up(),
                                 prober, findings, tick)
            await self._turn(ACCOUNT, units[ACCOUNT], clock, plan.account(),
                             prober, findings, tick)
        except ScanStopped as exc:  # the scan's own limit: time, budget or cancel
            self.stopped_reason = exc.reason
        if self.stopped_reason is None and not all(
                r.finished for r in self._records.values()):
            self.stopped_reason = "time limit reached"
        findings.extend(await self._sweep_late_callbacks(plan))
        return self._finalize(findings)

    async def _sweep_late_callbacks(self, plan: PassPlan) -> list[Finding]:
        """Poll, once more, every OOB probe whose callback had not arrived when its
        check stopped waiting (detection/checks/_oob.LateCallbacks). Sends nothing
        to the target, so it runs even after a stop; it waits only with time left."""
        checks = [c for c in (*self._active, *self._flow)
                  if isinstance(getattr(c, "late", None), LateCallbacks) and len(c.late)]
        self.late_callbacks = 0
        if not checks:
            return []
        wait = _oast_sweep_wait() if self.stopped_reason is None else 0.0
        if plan.engine_end is not None:
            wait = max(0.0, min(wait, plan.engine_end - now()))
        if wait:
            await asyncio.sleep(wait)
        out: list[Finding] = []
        for check in checks:
            out.extend(self._scored(check, check.late.sweep()))
        self.late_callbacks = len(out)
        return out

    def collected(self) -> list[Finding]:
        """What the current or last ``run`` has found so far, finalized: for a caller
        whose wait for ``run`` was cut short (a hard stop, a worker shutdown)."""
        return self._finalize(list(self._collected))

    def pass_report(self) -> list[dict[str, Any]]:
        """How far each pass of the last ``run`` got, in run order. The active pass
        counts inputs (an input is tested once every check that applies to it ran);
        the others count pages or checks."""
        out = []
        for name in (*ORDER, ACCOUNT):
            record = self._records.get(name)
            if record is None:
                continue
            if name == ACTIVE:
                tested = self._inputs_tested(record)
                out.append(record.to_dict(done=tested, total=len(self._input_last_unit)))
            else:
                out.append(record.to_dict())
        return out

    def coverage_report(self) -> dict[str, Any]:
        """The last ``run``'s pass report and input counts, for the scan's result."""
        passes = self.pass_report()
        active = next((p for p in passes if p["pass"] == ACTIVE), None)
        plan = self._input_plan
        untested = self.untested_inputs()
        return {
            "passes": passes,
            "inputs_tested": active["done"] if active else 0,
            "inputs_total": active["total"] if active else 0,
            "inputs_capped": self._inputs_capped,
            "inputs_route_repeats": self._inputs_route_repeats,
            # The scan policy's attack settings (detection/attack.py): what they left
            # out, by reason and by key, so a diff never calls those inputs fixed.
            "inputs_location_skipped": plan.location_skipped if plan else 0,
            "inputs_page_capped": plan.page_capped if plan else 0,
            "inputs_unchanged": plan.unchanged if plan else 0,
            # The pages whose inputs a changed-pages-only scan did not attack: a diff
            # never calls a finding with a parameter there fixed.
            "inputs_unchanged_pages": sorted(plan.unchanged_pages) if plan else [],
            "inputs_unchanged_untested": plan.unchanged_untested if plan else 0,
            "inputs_left_out": [list(k) for k in plan.left_out] if plan else [],
            "inputs_left_out_overflow": bool(plan.left_out_overflow) if plan else False,
            # The active pass's unfinished inputs, by key (a continuation scan's work).
            "inputs_untested": [
                [canonical_endpoint(i.url), str(i.location), i.name]
                for i in untested[:_MAX_LEFT_OUT_KEYS]],
            "inputs_untested_overflow": len(untested) > _MAX_LEFT_OUT_KEYS,
            "late_callbacks": self.late_callbacks,
            # What the access-control checks had to test once another account signed
            # in: None when a check did not run, 0 when it found nothing to ask about.
            "access_tested": {
                key: getattr(check, attr)
                for check in self._flow
                for cid, key, attr in (("idor-bola", "objects", "objects_tested"),
                                       ("vertical-privilege-escalation", "privileged_pages",
                                        "pages_tested"))
                if check.check_id == cid and getattr(check, attr, None) is not None
            },
        }

    async def _turn(
        self, name: str, units: list[Callable[[], Awaitable[list[Finding]]]],
        clock: PassClock, until: float | None, scan_prober: Prober,
        findings: list[Finding], tick: _Progress,
    ) -> None:
        """Run pass ``name`` from where it left off until it finishes or ``until``.

        A unit that ran into the pass deadline is not counted done (it runs again
        from the start on the next turn; what it found is kept, and duplicates
        collapse in :meth:`_finalize`). A check that swallowed the stop still ends
        the turn, as does a governed prober that refused a send.

        The active pass runs several units at once (:meth:`_turn_wide`); the other
        passes take theirs one at a time.
        """
        record = self._records[name]
        clock.start(until)
        try:
            width = active_concurrency() if name == ACTIVE else 1
            if width > 1:
                await self._turn_wide(record, units, clock, scan_prober, findings, tick,
                                      width)
                return
            while record.done < len(units):
                if clock.expired():
                    return
                if record.done in record.early:  # finished whole on an earlier turn
                    record.early.discard(record.done)
                    record.done += 1
                    continue
                record.started = True
                findings.extend(await units[record.done]())
                if clock.tripped:
                    return
                stop = getattr(scan_prober, "stopped_reason", None)
                if isinstance(stop, str) and stop:
                    raise ScanStopped(stop)
                record.done += 1
                tick.advance()
        except PassTimeUp:
            return
        finally:
            clock.start(None)

    async def _turn_wide(
        self, record: PassRecord, units: list[Callable[[], Awaitable[list[Finding]]]],
        clock: PassClock, scan_prober: Prober, findings: list[Finding], tick: _Progress,
        width: int,
    ) -> None:
        """One turn of the active pass with up to ``width`` units in flight.

        One unit at a time left the target's capacity unused: a check sends its
        probes one after another, so at ~1 s a response a 3,091-unit pass ran at two
        units a minute while the engine's cap of 5 requests in flight and its pacing
        were never reached (2026-12-03). The units are the same, started in the same
        order; only how many are in flight changes, and the HTTP engine still paces
        and caps what they send (detection/wire.py has the one check that gets the
        wire to itself).

        * Findings join the result in unit order, whatever order the units finish,
          so the report reads the same run to run.
        * When the pass's share or the scan ends, nothing new starts and the units
          in flight are waited for (their next send is refused, so they end at
          once). A unit that finished whole before that is recorded in
          ``record.early`` and never run again; one cut short runs again on the
          catch-up turn, what it found kept, as before. Progress ticks once per unit
          that finished whole.
        * A stop (the scan's limit, a cancel) or a check's own error is raised after
          the units in flight have ended, so none is left running. A cancel of the
          scan cancels them.
        """
        pending: dict[int, asyncio.Task[list[Finding]]] = {}
        held: dict[int, list[Finding]] = {}  # finished out of order; emitted in order
        upcoming = record.done
        stop: ScanStopped | None = None
        failure: BaseException | None = None

        def settle() -> None:
            # The pass's front edge: every unit before ``done`` is complete.
            while record.done < len(units) and record.done in record.early:
                record.early.discard(record.done)
                findings.extend(held.pop(record.done, []))
                record.done += 1

        try:
            while True:
                settle()
                while (stop is None and failure is None and not clock.tripped
                       and not clock.expired() and upcoming < len(units)
                       and len(pending) < width):
                    if upcoming not in record.early:
                        record.started = True
                        pending[upcoming] = asyncio.create_task(units[upcoming]())
                    upcoming += 1
                if not pending:
                    break
                finished, _ = await asyncio.wait(set(pending.values()),
                                                 return_when=asyncio.FIRST_COMPLETED)
                for index in [i for i, t in pending.items() if t in finished]:
                    task = pending.pop(index)
                    exc = task.exception()
                    if exc is None:
                        held[index] = task.result()
                        reason = getattr(scan_prober, "stopped_reason", None)
                        if isinstance(reason, str) and reason and stop is None:
                            stop = ScanStopped(reason)
                        if stop is None and failure is None and not clock.tripped:
                            record.early.add(index)
                            tick.advance()
                        # else: it ended under a stop, and runs again if there is a
                        # next turn; what it found is kept either way.
                    elif isinstance(exc, PassTimeUp):
                        pass  # the share ended under it: it runs again next turn
                    elif isinstance(exc, ScanStopped):
                        stop = stop or exc
                    elif failure is None:
                        failure = exc
        except BaseException:  # the scan itself was cancelled: take the units with it
            for task in pending.values():
                task.cancel()
            raise
        settle()
        for index in sorted(held):
            findings.extend(held.pop(index))
        if failure is not None:
            raise failure
        if stop is not None:
            raise stop

    def _input_done(self, record: PassRecord) -> list[bool]:
        """Per input with checks, in pass order: has every applicable check finished?
        Those before the pass's front edge, plus those whose units all finished early
        while an earlier unit was still running (``PassRecord.early``)."""
        done: list[bool] = []
        first = 0
        for last in self._input_last_unit:
            done.append(last < record.done or all(
                i < record.done or i in record.early for i in range(first, last + 1)))
            first = last + 1
        return done

    def _inputs_tested(self, record: PassRecord) -> int:
        return sum(self._input_done(record))

    def untested_inputs(self) -> list[InjectableInput]:
        """Inputs the last ``run``'s active pass did not finish (a time limit, a
        closing scan window): what a continuation scan picks up."""
        record = self._records.get(ACTIVE)
        if record is None:
            return []
        inputs = getattr(self, "_unit_inputs", [])
        return [inp for inp, ok in zip(inputs, self._input_done(record), strict=False)
                if not ok]

    def _split_site(self) -> tuple[list[SiteCheck], list[SiteCheck]]:
        """Site checks that may run any time, and the account pass: checks that send
        bursts of logins or create accounts (they can lock the scan's own account
        or trip the target's rate limiter for everything after them)."""
        regular: list[SiteCheck] = []
        account: list[SiteCheck] = []
        for check in self._site:
            touches = (getattr(check, "observes_throttling", False)
                       or getattr(check, "risk_class", None) == RiskClass.DESTRUCTIVE)
            (account if touches else regular).append(check)
        return regular, account

    def _units(
        self, retrying: RetryingProber, inputs: list[InjectableInput], endpoints: list[str],
    ) -> dict[str, list[Callable[[], Awaitable[list[Finding]]]]]:
        """Each pass's work as a list of units, in order. A unit is one endpoint
        (passive), one check on one host (site, account), one flow check, or one
        (input, check) pair (active): the same units :meth:`work_units` counts."""
        units: dict[str, list[Callable[[], Awaitable[list[Finding]]]]] = {
            name: [] for name in (*ORDER, ACCOUNT)}
        passive_prober = retrying.for_label("passive")
        seen: set[str] = set()
        for url in endpoints:
            endpoint = canonical_endpoint(url)
            if endpoint not in seen:
                seen.add(endpoint)
                units[PASSIVE].append(partial(self._passive_unit, passive_prober, endpoint))
        regular, account = self._split_site()
        by_host: dict[str, list[str]] = {}
        for url in endpoints:
            parts = urlsplit(url)
            by_host.setdefault(f"{parts.scheme}://{parts.netloc}/", []).append(url)
        for pass_name, checks in ((SITE, regular), (ACCOUNT, account)):
            for host_root, host_endpoints in by_host.items():
                for check in checks:
                    units[pass_name].append(partial(
                        self._site_unit, check, host_root, host_endpoints,
                        self._prober_for(check, retrying)))
        for check in self._flow:
            units[FLOW].append(partial(self._flow_unit, check, inputs, endpoints,
                                       self._prober_for(check, retrying)))
        plan = _plan_inputs(inputs)
        budgeted = plan.kept
        self._inputs_capped, self._inputs_route_repeats = plan.over_header, plan.route_repeats
        self._input_plan = plan
        self._input_last_unit = []
        self._unit_inputs: list[InjectableInput] = []
        # Active units run side by side; their probes share one gate, which a check
        # that reads response times holds exclusively (detection/wire.py).
        gate = WireGate()
        for inp in budgeted:
            applicable = [c for c in self._active if c.applies_to(inp)]
            for check in applicable:
                prober = GatedProber(self._prober_for(check, retrying), gate,
                                     exclusive=bool(getattr(check, "serial", False)))
                units[ACTIVE].append(partial(self._active_unit, check, inp, prober))
            if applicable:
                self._input_last_unit.append(len(units[ACTIVE]) - 1)
                self._unit_inputs.append(inp)
        return units

    def _prober_for(self, check, retrying: Prober) -> Prober:  # type: ignore[no-untyped-def]
        """What ``check`` sends through. Every check gets one retry of a probe the rate
        limiter refused (a lost probe is an untested input), reported under its own
        id. A check whose verdict *is* whether the target throttles it gets the raw
        prober, since a retry would hide the refusal it is looking for."""
        if not isinstance(retrying, RetryingProber):
            return retrying
        if getattr(check, "observes_throttling", False):
            return retrying.inner
        # Every registered check has an id; a missing one must cost a label, not a scan.
        label = getattr(check, "check_id", "") or type(check).__name__
        return retrying.for_label(label)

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

    async def _site_unit(self, check, host_root: str, host_endpoints: list[str],  # type: ignore[no-untyped-def]
                         prober: Prober) -> list[Finding]:
        return self._scored(check, await check.scan(host_root, host_endpoints, prober))

    async def _passive_unit(self, prober: Prober, endpoint: str) -> list[Finding]:
        result = await prober.send(ProbeRequest("GET", endpoint, marker="passive-baseline"))
        if not result.ok or result.transaction is None:
            return []
        # Passive checks read headers and body as the application's. If a CDN error
        # page, a throttle, a bot challenge or a WAF block answered instead, none of
        # that is the app's — inspecting it reports the intermediary's headers as
        # the target's (missing CSP on a Cloudflare 520, etc.). Skip the endpoint.
        if not is_application(result.transaction):
            return []
        out: list[Finding] = []
        for check in self._passive:
            if check.applies_to_endpoint(endpoint):
                out.extend(self._scored(check, check.inspect(result.transaction)))
        return out

    async def _active_unit(self, check, inp: InjectableInput,  # type: ignore[no-untyped-def]
                           prober: Prober) -> list[Finding]:
        return self._scored(check, await check.run(inp, prober))

    async def _flow_unit(self, check, inputs: list[InjectableInput],  # type: ignore[no-untyped-def]
                         endpoints: list[str], prober: Prober) -> list[Finding]:
        return self._scored(check, await check.run(inputs, endpoints, prober))

    def _finalize(self, findings: list[Finding]) -> list[Finding]:
        # Deduplicate on the corrected key, keep distinct things one check found at
        # one URL apart, and report host-wide conditions once per host rather than once
        # per crawled page (detection/aggregation.py).
        normalized = normalize(findings)
        # One out-of-band fetch can satisfy several OOB checks (a URL fetcher trips
        # both ssrf and rfi). Collapse the family per injection point so one fetch is
        # one finding, keeping only sinks the callback actually proved.
        reconciled = reconcile_oob(normalized)
        return sorted(
            reconciled,
            key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), -f.confidence),
        )


def build_default_engine(  # type: ignore[no-untyped-def]
    oast=None,
    idor_secondary: Prober | None = None,
    dom_renderer: DomRenderer | None = None,
    allow_destructive: bool = False,
    profile: str = "deep",
    site_type: str = "web",
    api_operations: list[Operation] | None = None,
    anonymous_prober: Prober | None = None,
    fresh_prober: Prober | None = None,
    graphql_schema: dict | None = None,
    resolve_cname=None,
    idor_anonymous: Prober | None = None,
    advisory_lookup=None,
    policy_checks: frozenset[str] | None = None,
    identities: list | None = None,
) -> LocalDetectionEngine:
    """The default check catalog.

    ``policy_checks`` — the ids the scan's policy enables; ``None`` falls back to
    ``profile`` ("deep" everything, "light" the allowlist). See ``_for_profile``.

    ``oast`` enables the out-of-band checks (SSRF, blind cmdi, blind SQLi, blind XXE).
    ``idor_secondary`` — a prober authenticated as a *second* identity — enables the
    IDOR/BOLA differential; ``identities`` (detection/identities.py) — the scan's
    personas, each a labelled prober at level ``lower`` or ``peer`` — replaces it with
    several; ``idor_anonymous`` — a prober with no credentials — lets it
    rule out objects anyone may read (a public catalogue is not BOLA). ``dom_renderer``
    — a browser renderer — enables DOM XSS.
    Each is omitted when its collaborator is absent.

    ``allow_destructive`` — when True, adds the DESTRUCTIVE checks (default-credential
    login attempts, user enumeration, login-lockout bursting). They are excluded by
    default because they send real logins that can lock accounts or authenticate; a
    scan must opt in and the
    opt-in is audit-logged upstream.

    ``site_type="api"`` drops the checks that only apply to HTML (see
    ``_API_EXCLUDED_CHECK_IDS``). ``api_operations`` + ``anonymous_prober`` — the
    parsed API definition and a credential-free prober — enable
    :class:`ApiAuthNotEnforcedCheck`; without both it is not added, which is the case
    for every scan that has no definition.

    ``fresh_prober`` — a prober that starts each request from a new session
    (``FreshSessionProber``) — lets the session-identifier and anti-CSRF-token checks
    compare a value across *independent* sessions. Without it those checks stay silent,
    since a value constant within one session is the correct per-session shape.

    ``resolve_cname`` — an async host -> CNAME-chain lookup — lets the subdomain
    takeover check confirm that a provider's "unclaimed" page belongs to a record that
    points at that provider. Without it the page is reported only as unconfirmed.

    ``advisory_lookup`` — an async package-advisory source
    (:mod:`detection.intel.advisories`) — lets the dependency check match every package
    it reads off the site. Without it only packages in the bundled feed are matched."""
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
        # Only fires on prompt-shaped inputs of AI-feature endpoints; deep profile only.
        LlmAppCheck(),
    ]
    if oast is not None:
        active.append(SsrfCheck(oast))
        active.append(OobCommandInjectionCheck(oast))
        active.append(OobSqlInjectionCheck(oast))
        active.append(RemoteFileInclusionCheck(oast))
    if allow_destructive:
        # Sends tampered money/quantity values that can create real transactions.
        active.append(BusinessLogicNumericCheck())
        # Redeems a recorded coupon/voucher code twice — uses the code up.
        active.append(BusinessLogicReuseCheck())
    site_checks: list[SiteCheck] = [
        SensitiveFilesCheck(),
        DependencyCheck(lookup=advisory_lookup),
        CorsCheck(),
        HostHeaderCheck(),
        SubdomainTakeoverCheck(resolve_cname=resolve_cname),
        CachePoisoningCheck(),
        GraphqlIntrospectionCheck(),
        GraphqlInjectionCheck(),
        ServerConfigCheck(),
        ApiDocsExposureCheck(),
        ApiVersionSiblingCheck(),
        ContentDiscoveryCheck(),
        # Both need a fresh-session prober to compare a value across independent
        # sessions; without one they stay silent rather than flag the per-session
        # token / reused id a single session shows by design.
        CsrfTokenStrengthCheck(fresh_prober=fresh_prober),
        AspxCookielessXssCheck(),
        HttpMethodsCheck(),
        SessionTokenQualityCheck(fresh_prober=fresh_prober),
    ]
    if allow_destructive:
        # User enumeration submits real wrong-password logins for common usernames
        # (admin, root, …). Each one counts toward the target's lockout, so it is a
        # login-sending check like the rest of this list, not a safe default.
        site_checks.append(UserEnumerationCheck())
        site_checks.append(DefaultCredentialsCheck())
        site_checks.append(WeakLockoutCheck())
        site_checks.append(ApiRateLimitCheck())
        site_checks.append(OtpBruteForceCheck())
        site_checks.append(RegistrationWeaknessCheck())
        site_checks.append(PasswordPolicyCheck())
        site_checks.append(PasswordResetAbuseCheck())
    flow_checks: list[FlowCheck] = [
        StoredXssCheck(),
        XxeCheck(oast),
        IdorCheck(idor_secondary, idor_anonymous, identities=identities),
        AuthorizationBypassCheck(),
        VerticalPrivEscCheck(idor_secondary, api_operations, identities=identities),
        DomXssCheck(dom_renderer),
        ClientStorageCheck(dom_renderer),
        PostMessageCheck(dom_renderer),
        SecretInLinkCheck(),
        MassAssignmentCheck(),
        ApiPaginationLimitCheck(),
    ]
    if api_operations and anonymous_prober is not None:
        # Needs the API definition (which operations claim to require auth) and a
        # credential-free prober. Absent either, there is nothing it could decide.
        flow_checks.append(
            ApiAuthNotEnforcedCheck(api_operations, anonymous_prober, allow_destructive)
        )
    if api_operations:
        # Reads the read-only properties straight off the definition, so it needs no
        # collaborator. Gated on destructive inside the check: confirming that a POST
        # binds a read-only field means really creating the object.
        flow_checks.append(ApiReadOnlyWriteCheck(api_operations, allow_destructive))
    if api_operations and graphql_schema:
        # Needs a cycle the schema itself declares; inert for REST definitions.
        flow_checks.append(GraphqlDepthLimitCheck(api_operations, graphql_schema))
    engine = LocalDetectionEngine(
        active_checks=active,
        passive_checks=[
            SecurityHeadersCheck(),
            ApiServerErrorCheck(),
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
            KnownComponentsCheck(),
            FlashContentCheck(),
        ],
        site_checks=site_checks,
        flow_checks=flow_checks,
    )
    return _for_profile(engine, profile, site_type, policy_checks)
