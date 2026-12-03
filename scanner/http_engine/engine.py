"""GuardedHttpEngine — the only sanctioned way to reach the network.

Phase 1 guarantee (unchanged): it is impossible to send an out-of-scope or
unauthorized request. ``ScopeManager.guard(url)`` runs before every public call
*and* on the actual outgoing ``httpx.Request`` via an event hook, so even a
followed redirect is gated at the wire.

Phase 2 additions:
  * session/cookie persistence across requests (httpx cookie jar, exposed);
  * custom default headers;
  * ``post()`` (needed for form login and, later, form-based probes);
  * **per-host** rate limiting (a slow target must not starve a fast one, and one
    host must not be hammered because another is idle);
  * a ``scope`` accessor so higher layers (crawler, authenticator) share the gate.

Hardening additions:
  * **Resolved-IP pinning** (:class:`PinnedTransport`): the egress policy judges the
    addresses a hostname resolves to, and the transport then connects to *that*
    address rather than letting the connect phase resolve again — a rebinding DNS
    server cannot swap in a blocked address between the check and the connect.
  * **Adaptive backoff**: a 429/503 or a ``Retry-After`` slows the pacing for that
    host only (honouring Retry-After, otherwise exponential 1 s → 30 s, decaying
    on success). ``backoff_events`` and ``rate_limited_hosts`` let a scan report
    "the target rate-limited us N times".
  * **Per-scan rate**: ``requests_per_second`` (or ``DAST_DEFAULT_RPS``) sets the
    per-host pacing; ``from_settings`` is the API-facing constructor.
  * **Verified TLS for operator credentials** (``verify_hosts``): scanners skip
    target certificate verification by necessity, but the operator's own secrets —
    an OAuth client secret sent to the token endpoint, a form-login password —
    must not travel over an unverified TLS session, or a network attacker between
    the scanner and the IdP can read them. Requests to hosts named in
    ``verify_hosts`` go through a second client with ``verify=True`` that shares the
    cookie jar and default headers; the target itself stays unverified.

Rate limiting and concurrency caps remain ON by default — a safeguard, not a knob.
"""

from __future__ import annotations

import asyncio
import os
import weakref
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from types import TracebackType
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from scanner.scope import BlockedEgressError, ScopeManager
from scanner.scope import egress as egress_policy
from scanner.transport import RATE_LIMIT_STATUSES

DEFAULT_PER_HOST_INTERVAL = 0.1  # 10 rps per host
MAX_REQUESTS_PER_SECOND = 100.0
BACKOFF_INITIAL_SECONDS = 1.0
BACKOFF_MAX_SECONDS = 30.0
RETRY_AFTER_CAP_SECONDS = 60.0
_RATE_LIMIT_STATUSES = RATE_LIMIT_STATUSES
#: Cloudflare-style "the origin failed or was unreachable" statuses. Counted (so a scan
#: can say how many probes got the CDN's own error page instead of the app) but never
#: a reason to slow down.
_CDN_ORIGIN_ERRORS = frozenset(range(520, 528)) | {530}


def _default_interval() -> float:
    """The base per-host interval: ``DAST_DEFAULT_RPS`` when set and valid, else
    :data:`DEFAULT_PER_HOST_INTERVAL`. A bad value falls back rather than failing."""
    raw = os.environ.get("DAST_DEFAULT_RPS", "").strip()
    if raw:
        try:
            return interval_for_rps(float(raw))
        except ValueError:
            pass
    return DEFAULT_PER_HOST_INTERVAL


def interval_for_rps(rps: float) -> float:
    """Validate a requests-per-second setting and convert it to a per-host interval.
    Only values in (0, 100] are accepted: 0 or negative means "never send", and
    above 100 rps a scanner is a load test."""
    try:
        value = float(rps)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"requests_per_second must be a number, got {rps!r}") from exc
    if value != value or not 0 < value <= MAX_REQUESTS_PER_SECOND:
        raise ValueError(
            f"requests_per_second must be in (0, {MAX_REQUESTS_PER_SECOND:g}], got {rps!r}"
        )
    return 1.0 / value


def parse_retry_after(value: str | None, *, now: datetime | None = None) -> float | None:
    """Seconds to wait per a ``Retry-After`` header (delta-seconds or an HTTP date),
    capped at :data:`RETRY_AFTER_CAP_SECONDS`. None when absent or unparseable."""
    if value is None:
        return None
    text = value.strip()
    if not text:
        return None
    seconds: float | None = None
    if text.isdigit():
        seconds = float(text)
    else:
        try:
            when = parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        seconds = (when - (now or datetime.now(UTC))).total_seconds()
    return max(0.0, min(seconds, RETRY_AFTER_CAP_SECONDS))


class PinnedTransport(httpx.AsyncHTTPTransport):
    """An ``AsyncHTTPTransport`` that connects to the address the egress policy
    already judged (DNS rebinding defence).

    For a request whose host is a name, the host is resolved through the egress
    module's cached resolver — the same cache the scope guard used, so there is one
    resolution per host per process — every address is judged, and the request is
    rewritten to the chosen IP literal. The request's ``Host`` header (the original
    name, or a forged one a check set) and the TLS SNI
    (``request.extensions["sni_hostname"]``) are preserved, so the server sees the
    Host it was sent and certificate verification (where enabled) still checks the
    hostname. The rewrite happens only here, inside the transport: cookies,
    redirects and scope checks at the client layer keep seeing the original URL.

    Pinning is skipped for IP-literal hosts, when ``DAST_EGRESS_RESOLVE=0``, and
    when the resolver returns nothing (mocked transports, NXDOMAIN); the request
    then passes through unchanged to the underlying connection pool, which is what
    respx intercepts.
    """

    #: host -> the address it was last connected to, for the scan's result: which
    #: edge a scan reached is one of the things that differs between runs.
    pinned: dict[str, str]

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = (request.url.host or "").lower()
        pinned = await self._pin(host)
        if pinned is None:
            return await super().handle_async_request(request)
        if not hasattr(self, "pinned"):
            self.pinned = {}
        self.pinned[host] = pinned
        headers = httpx.Headers(request.headers)
        # The Host header is the request's own: httpx set it from the URL, or a check
        # set it on purpose (a forged Host is how DNS rebinding and Host-header
        # poisoning are tested). Overwriting it sent the real name instead, so every
        # such test of a named target saw the real site and reported it as accepting
        # any Host. Only the address connected to changes here.
        if "host" not in headers:
            headers["Host"] = request.url.netloc.decode("ascii")
        extensions = dict(request.extensions)
        if request.url.scheme == "https":
            extensions["sni_hostname"] = host
        rewritten = httpx.Request(
            request.method,
            request.url.copy_with(host=pinned),
            headers=headers,
            stream=request.stream,
            extensions=extensions,
        )
        return await super().handle_async_request(rewritten)

    @staticmethod
    async def _pin(host: str) -> str | None:
        if not host or egress_policy.is_ip_literal(host) or not egress_policy.resolution_enabled():
            return None
        refusal = await egress_policy.egress_refusal_resolved(host)
        if refusal is not None:
            raise BlockedEgressError(host, refusal)
        return await egress_policy.pinned_address(host)



def jar_domain(domain: str) -> str:
    """The domain to store a hand-set cookie under so the jar sends it back.

    Python's cookie jar (which httpx uses) files every cookie from a host without a
    dot under ``<host>.local`` — ``localhost`` becomes ``localhost.local`` — and only
    returns a cookie whose domain matches that. A cookie set by hand under plain
    ``localhost``, or a Docker service name like ``dvwa``, was stored and never sent:
    a pasted session cookie, a pre-login cookie or a browser login's session reached
    no request. Dotted names are returned unchanged.
    """
    bare = (domain or "").strip()
    if bare and "." not in bare.strip("."):
        return bare + ".local"
    return bare


def host_domain(domain: str, host: str = "") -> str:
    """The real host a jar cookie's domain stands for: :func:`jar_domain` undone.

    A cookie the jar filed under ``localhost.local`` belongs to ``localhost``, and
    nothing outside the jar knows the ``.local`` convention: handed to a browser as
    ``localhost.local`` it was never sent to ``localhost``, so a scan signed in with
    a cookie crawled a local app's admin panel as the login page (2026-12-03), and
    matched against a request host it was left out of cookie-input probes. ``host``
    is the host the cookie is for: when the domain *is* that host (an mDNS
    ``printer.local``), it is kept as it is."""
    bare = (domain or "").strip().lstrip(".").lower()
    if host and bare == host.strip().lower():
        return bare
    if bare.endswith(".local") and bare[:-6] and "." not in bare[:-6]:
        return bare[:-6]
    return bare

@dataclass
class _SharedHost:
    """Pacing state for one host, shared by every engine on one event loop."""

    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    last_sent: float | None = None


#: Per event loop (an asyncio lock belongs to one), per host. Weak, so a finished
#: loop's state goes with it.
_SHARED_HOSTS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, _SharedHost]] = (
    weakref.WeakKeyDictionary())


def _shared_host(host: str) -> _SharedHost:
    loop = asyncio.get_event_loop()
    return _SHARED_HOSTS.setdefault(loop, {}).setdefault(host, _SharedHost())


#: Bounds on what :attr:`GuardedHttpEngine.issued_session_cookies` keeps.
_MAX_ISSUED_COOKIE_NAMES = 20
_MAX_ISSUED_COOKIE_VALUES = 30


class GuardedHttpEngine:
    def __init__(
        self,
        scope: ScopeManager,
        *,
        max_concurrency: int = 5,
        per_host_interval_seconds: float | None = None,
        requests_per_second: float | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = False,
        headers: dict[str, str] | None = None,
        verify_tls: bool = False,
        verify_hosts: Iterable[str] | None = None,
    ) -> None:
        """
        ``requests_per_second`` (validated, in (0, 100]) takes precedence over
        ``per_host_interval_seconds``; with neither, ``DAST_DEFAULT_RPS`` or the
        built-in default applies. ``verify_hosts`` names hosts (case-insensitive,
        optionally ``host:port``) whose TLS certificates *must* verify — the
        operator's IdP / login hosts — while the scan target stays unverified.
        """
        self._scope = scope
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._max_concurrency = max_concurrency
        if requests_per_second is not None:
            self._per_host_interval = interval_for_rps(requests_per_second)
        elif per_host_interval_seconds is not None:
            self._per_host_interval = max(0.0, float(per_host_interval_seconds))
        else:
            self._per_host_interval = _default_interval()
        self._host_last_sent: dict[str, float] = {}
        # Adaptive backoff state, per host: the current extra interval (exponential
        # ladder) and the earliest loop time the next request may be sent.
        self._host_backoff: dict[str, float] = {}
        self._host_not_before: dict[str, float] = {}
        self.backoff_events: dict[str, int] = {}
        self.rate_limited_hosts: set[str] = set()
        self.edge_error_events: dict[str, int] = {}
        #: Session-cookie values the target issued, by cookie name, in the order they
        #: arrived (distinct consecutive values only; bounded). A session id that counts
        #: up while the scan clicks through the app is predictable even inside one
        #: session — DVWA's dvwaSession is issued by a form POST, never by the GET of
        #: the site root the session check reads (recall suite, 2026-11-28). Held in
        #: memory for the scan only; read by detection.checks.session_token_quality.
        self.issued_session_cookies: dict[str, list[str]] = {}
        self._sleep = asyncio.sleep  # patched by tests to avoid real waits
        # Credentials carried in the query string (an API key in the URL). Merged per
        # request rather than set on the client — see ``set_default_query_param``.
        self._default_query: dict[str, str] = {}
        # The browser session a login produced (a ``BrowserSession``), kept so the
        # browser crawl can start from it. None for every non-browser login.
        self.browser_session = None
        self._verify_hosts = frozenset(_normalise_host(h) for h in (verify_hosts or ()) if h)
        # TLS verification is OFF by default: scan targets (test/staging/appliances)
        # routinely present self-signed, expired, or hostname-mismatched certificates,
        # and a scanner that refuses them cannot do its job — Burp, ZAP, Nikto and
        # Nessus all skip target-cert verification for the same reason. An untrusted
        # cert is reported as a *finding* instead of aborting the scan.
        self._client = httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=follow_redirects,
            headers=headers or {},
            transport=PinnedTransport(verify=verify_tls),
            event_hooks={"request": [self._on_request]},
        )
        # Operator credentials (OAuth client secrets, login passwords) must not
        # travel over unverified TLS: hosts in ``verify_hosts`` use this client.
        # Same cookie jar (a login there must populate the scan session), same
        # default headers, same wire-level scope hook.
        self._verified_client: httpx.AsyncClient | None = None
        if self._verify_hosts and not verify_tls:
            self._verified_client = httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=follow_redirects,
                headers=headers or {},
                transport=PinnedTransport(verify=True),
                event_hooks={"request": [self._on_request]},
            )
            self._verified_client.cookies.jar = self._client.cookies.jar

    @classmethod
    def from_settings(
        cls,
        scope: ScopeManager,
        *,
        rate_limit_rps: float | None = None,
        max_concurrency: int | None = None,
        verify_hosts: Iterable[str] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
        follow_redirects: bool = False,
        verify_tls: bool = False,
    ) -> GuardedHttpEngine:
        """Build an engine from per-scan settings as the API holds them: ``None``
        means "use the default". ``rate_limit_rps`` outside (0, 100] raises
        ``ValueError`` so the API can turn it into a 422."""
        kwargs: dict[str, object] = {
            "requests_per_second": rate_limit_rps,
            "verify_hosts": verify_hosts,
            "headers": headers,
            "follow_redirects": follow_redirects,
            "verify_tls": verify_tls,
        }
        if max_concurrency is not None:
            kwargs["max_concurrency"] = max_concurrency
        if timeout is not None:
            kwargs["timeout"] = timeout
        return cls(scope, **kwargs)  # type: ignore[arg-type]

    @property
    def scope(self) -> ScopeManager:
        return self._scope

    @property
    def cookies(self) -> httpx.Cookies:
        """The live session cookie jar (populated by login, reused on later requests)."""
        return self._client.cookies

    @property
    def per_host_interval(self) -> float:
        """Base seconds between requests to one host (before any backoff)."""
        return self._per_host_interval

    @property
    def requests_per_second(self) -> float | None:
        return 1.0 / self._per_host_interval if self._per_host_interval > 0 else None

    @property
    def max_concurrency(self) -> int:
        return self._max_concurrency

    @property
    def verify_hosts(self) -> frozenset[str]:
        return self._verify_hosts

    def set_default_header(self, name: str, value: str) -> None:
        """Set a default header sent on every subsequent request.

        Used by OAuth2 auth to install (and later refresh) the bearer token on the
        engine, so a token acquired or renewed mid-scan applies to every probe
        without threading it through each call site.
        """
        self._client.headers[name] = value
        if self._verified_client is not None:
            self._verified_client.headers[name] = value

    def default_header(self, name: str) -> str | None:
        """The current value of a header installed with :meth:`set_default_header`,
        or None — so a browser crawl can carry the same credential."""
        return self._client.headers.get(name)

    def set_default_query_param(self, name: str, value: str) -> None:
        """Add a query parameter to every subsequent request — an API key carried in
        the URL rather than a header.

        Deliberately *not* httpx's ``client.params``: assigning that replaces the
        outgoing URL's query string outright, so a probe sent to
        ``/search?q=<payload>`` would go out as ``/search?api_key=…`` with the
        payload discarded. Every query-injection probe would then be testing nothing
        while appearing to run. This merges instead, and a parameter already present
        on the URL wins — so a probe deliberately injecting into the credential
        parameter still tests it.
        """
        self._default_query[name] = value

    def set_default_cookie(self, name: str, value: str, domain: str = "") -> None:
        """Set a cookie sent on every subsequent request.

        ``domain`` should be the target host: a credential cookie left domainless is
        attached to *every* host the engine talks to, which would hand the scan's
        token to any other in-scope host it happens to touch.
        """
        domain = jar_domain(domain)
        self._client.cookies.set(name, value, domain=domain, path="/")
        if self._verified_client is not None:
            self._verified_client.cookies.set(name, value, domain=domain, path="/")

    def requires_verified_tls(self, url: str) -> bool:
        """Whether ``url`` is on a host whose certificate must verify."""
        if not self._verify_hosts:
            return False
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
        if not host:
            return False
        if host in self._verify_hosts:
            return True
        return parts.port is not None and f"{host}:{parts.port}" in self._verify_hosts

    async def _on_request(self, request: httpx.Request) -> None:
        # Wire-level gate: fires for the initial request AND any redirect httpx
        # follows. Raising here aborts the send before bytes leave. The resolved
        # form also judges the addresses the hostname maps to (egress policy).
        await self._scope.guard_resolved(str(request.url))

    # ------------------------------------------------------------------ pacing
    def pending_delay(self, host: str) -> float:
        """Seconds the next request to ``host`` would wait right now (pacing plus
        any active backoff). Diagnostic; the throttle computes the same thing."""
        host = host.lower()
        now = asyncio.get_event_loop().time()
        interval = max(self._per_host_interval, self._host_backoff.get(host, 0.0))
        last = _shared_host(host).last_sent
        paced = interval - (now - (-float("inf") if last is None else last))
        held = self._host_not_before.get(host, 0.0) - now
        return max(0.0, paced, held)

    @property
    def pinned_addresses(self) -> dict[str, str]:
        """host -> the IP address this engine's requests to it connected to."""
        out: dict[str, str] = {}
        for client in (self._client, self._verified_client):
            transport = getattr(client, "_transport", None) if client is not None else None
            out.update(getattr(transport, "pinned", None) or {})
        return out

    def current_backoff(self, host: str) -> float:
        """The host's current extra interval on the exponential ladder (0 = none)."""
        return self._host_backoff.get(host.lower(), 0.0)

    async def _throttle(self, host: str) -> None:
        # One clock per host so hosts don't interfere with each other's pacing, and
        # one per host *in this process*, not per engine: a worker runs several scans
        # at once, and two scans of one host, each at its own rate, sent the sum
        # (scan-reproducibility V22). Each engine still waits its own interval, but
        # counted from the last request any engine sent to that host.
        shared = _shared_host(host)
        async with shared.lock:
            loop = asyncio.get_event_loop()
            last = shared.last_sent
            interval = max(self._per_host_interval, self._host_backoff.get(host, 0.0))
            wait = 0.0 if last is None else interval - (loop.time() - last)
            wait = max(wait, self._host_not_before.get(host, 0.0) - loop.time())
            if wait > 0:
                await self._sleep(wait)
            self._host_not_before.pop(host, None)  # the one-shot hold is consumed
            shared.last_sent = self._host_last_sent[host] = loop.time()

    def _record_issued_cookies(self, response: httpx.Response) -> None:
        from scanner.session_cookie import is_session_cookie

        for header in response.headers.get_list("set-cookie"):
            pair = header.split(";", 1)[0]
            name, _, value = pair.partition("=")
            name, value = name.strip(), value.strip()
            if not value or not is_session_cookie(name):
                continue
            seen = self.issued_session_cookies.get(name)
            if seen is None:
                if len(self.issued_session_cookies) >= _MAX_ISSUED_COOKIE_NAMES:
                    continue
                seen = self.issued_session_cookies[name] = []
            if (not seen or seen[-1] != value) and len(seen) < _MAX_ISSUED_COOKIE_VALUES:
                seen.append(value)

    def _record_response(self, host: str, response: httpx.Response) -> None:
        self._record_issued_cookies(response)
        # Only an explicit refusal (429 Too Many Requests, 503 Service Unavailable)
        # means "slow down". Retry-After is honoured *on those* — RFC 6585/9110 define
        # it for 429 and 503. On any other status it is not a rate-limit signal: a CDN
        # attaches ``Retry-After: 60`` to its own 520 "origin error" page, and treating
        # that as throttling paused a whole scan for ~54 of its 60 minutes when the
        # 520s were caused by the scanner's own oversized probes, not by the target.
        limited = response.status_code in _RATE_LIMIT_STATUSES
        retry_after = (
            parse_retry_after(response.headers.get("Retry-After")) if limited else None
        )
        if response.status_code in _CDN_ORIGIN_ERRORS:
            self.edge_error_events[host] = self.edge_error_events.get(host, 0) + 1
        if not limited:
            # Decay: halve the ladder on each success until it is below the base.
            current = self._host_backoff.get(host)
            if current is not None:
                current /= 2
                if current < max(self._per_host_interval, BACKOFF_INITIAL_SECONDS / 2):
                    self._host_backoff.pop(host, None)
                else:
                    self._host_backoff[host] = current
            return
        previous = self._host_backoff.get(host, 0.0)
        ladder = (
            BACKOFF_INITIAL_SECONDS if previous <= 0 else min(previous * 2, BACKOFF_MAX_SECONDS)
        )
        self._host_backoff[host] = ladder
        delay = retry_after if retry_after is not None else ladder
        self._host_not_before[host] = asyncio.get_event_loop().time() + delay
        self.backoff_events[host] = self.backoff_events.get(host, 0) + 1
        self.rate_limited_hosts.add(host)

    # ---------------------------------------------------------------- requests
    async def request(self, method: str, url: str, **kwargs: object) -> httpx.Response:
        # A credential carried in the query string is merged here rather than set as
        # a client-level param, which would overwrite the probe's own query — see
        # ``set_default_query_param``. Merged before the scope gate so the URL that
        # is judged is the URL that is sent.
        if self._default_query:
            url = _merge_default_query(url, self._default_query)
        # Pre-flight gate: refuse before acquiring a slot or building a request.
        await self._scope.guard_resolved(url)
        host = (urlsplit(url).hostname or "").lower()
        # Pace before taking a slot: a host in long backoff must not park its
        # waiting requests in the concurrency slots other hosts need.
        await self._throttle(host)
        async with self._semaphore:
            if self._verified_client is not None and self.requires_verified_tls(url):
                # Built by the main client (its default headers + shared cookies),
                # sent by the verifying one.
                built = self._client.build_request(method, url, **kwargs)  # type: ignore[arg-type]
                response = await self._verified_client.send(built)
            else:
                response = await self._client.request(method, url, **kwargs)  # type: ignore[arg-type]
        self._record_response(host, response)
        return response

    async def get(self, url: str, **kwargs: object) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def head(self, url: str, **kwargs: object) -> httpx.Response:
        return await self.request("HEAD", url, **kwargs)

    async def post(self, url: str, **kwargs: object) -> httpx.Response:
        return await self.request("POST", url, **kwargs)

    async def aclose(self) -> None:
        await self._client.aclose()
        if self._verified_client is not None:
            await self._verified_client.aclose()

    async def __aenter__(self) -> GuardedHttpEngine:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()


def _merge_default_query(url: str, defaults: dict[str, str]) -> str:
    """Add ``defaults`` to ``url``'s query, without disturbing what is already there.

    A name already present on the URL is left alone: when a probe is injecting into
    the very parameter that carries the credential, the probe's value is the point of
    the request, and overwriting it would silently make that parameter untestable.
    """
    parts = urlsplit(url)
    existing = parse_qsl(parts.query, keep_blank_values=True)
    present = {name for name, _ in existing}
    merged = existing + [(k, v) for k, v in defaults.items() if k not in present]
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(merged), parts.fragment)
    )


def _normalise_host(value: str) -> str:
    """``verify_hosts`` entries may be a bare host, ``host:port`` or a full URL."""
    text = value.strip().lower()
    if "://" in text:
        parts = urlsplit(text)
        host = (parts.hostname or "").rstrip(".")
        return f"{host}:{parts.port}" if parts.port else host
    return text.rstrip(".")
