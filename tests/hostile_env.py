"""Hostile-environment targets for false-positive testing (testing plan, layer 1).

A **hardened clean app** that should produce no findings at all, and wrappers that
put it behind the things that broke the NexusLine scan: a CDN that answers some
requests with its own error page, a rate limiter, a WAF block page, a site-wide
bot challenge, and a catch-all single-page-app shell.

Everything is an in-process fake :class:`~scanner.transport.Prober` — no network, no
real server — so the whole default check catalogue runs in a second or two. A finding
on any of these targets is a false positive by construction: the app underneath is
clean, and whatever answered instead of it was not the app.
"""

from __future__ import annotations

import html
import json
from collections.abc import Callable
from urllib.parse import parse_qsl, urlsplit

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult, merge_query

HOST = "app.test"
BASE = f"https://{HOST}/"

#: Every hardening header the passive checks look for, set the way a careful app would.
_HARDENED_HEADERS = {
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    ),
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "x-xss-protection": "0",
    "cache-control": "no-store",
}

_HOME = (
    "<!doctype html><html><head><title>Clean app</title></head><body>"
    "<h1>Welcome</h1><p>A plain, correctly built page.</p>"
    "<a href='/search?q=news'>Search</a> <a href='/api/items?limit=10'>Items</a>"
    "</body></html>"
)


def _tx(method: str, url: str, status: int, headers: dict[str, str], body: str) -> HttpTransaction:
    return HttpTransaction(method, url, status, {k.lower(): v for k, v in headers.items()},
                           body, 5.0)


def _all_values(probe: ProbeRequest) -> list[str]:
    """Every attacker-influenced value in a probe: query, form body, raw body."""
    url = merge_query(probe.url, probe.params)
    values = [v for _, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    values += list(probe.data.values())
    if probe.content:
        values.append(probe.content)
    return values


class CleanApp:
    """A small app built correctly: validates input, escapes output, rejects foreign
    Host headers, sets every hardening header, and answers unknown paths with a real
    404. It sets no cookies and has no login form."""

    def __init__(self) -> None:
        self.requests = 0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self.requests += 1
        return ProbeResult(probe, self.respond(probe))

    def respond(self, probe: ProbeRequest) -> HttpTransaction:
        url = merge_query(probe.url, probe.params)
        parts = urlsplit(url)
        method = probe.method.upper()
        host_override = {k.lower(): v for k, v in probe.headers.items()}.get("host")
        if host_override and host_override.split(":")[0] != HOST:
            return _tx(method, url, 421, {**_HARDENED_HEADERS}, "Misdirected request")
        if method not in {"GET", "HEAD", "POST", "OPTIONS"}:
            return _tx(method, url, 405, {**_HARDENED_HEADERS, "allow": "GET, HEAD, POST, OPTIONS"},
                       "Method not allowed")
        if method == "OPTIONS":
            allow = {**_HARDENED_HEADERS, "allow": "GET, HEAD, POST, OPTIONS"}
            return _tx(method, url, 204, allow, "")
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        path = parts.path or "/"
        if path == "/":
            return _tx(method, url, 200, _HARDENED_HEADERS, _HOME)
        if path == "/search":
            q = html.escape(query.get("q", ""), quote=True)
            body = (f"<!doctype html><html><body><h1>Results</h1>"
                    f"<p>No results for <b>{q}</b>.</p></body></html>")
            return _tx(method, url, 200, _HARDENED_HEADERS, body)
        if path == "/api/items":
            api_headers = {**_HARDENED_HEADERS, "content-type": "application/json"}
            raw = query.get("limit", "10")
            if not raw.isdigit() or not 1 <= int(raw) <= 100:
                return _tx(method, url, 400, api_headers,
                           json.dumps({"error": "limit must be an integer from 1 to 100"}))
            items = [{"id": i, "name": f"item {i}"} for i in range(1, int(raw) + 1)]
            return _tx(method, url, 200, api_headers, json.dumps({"items": items}))
        if path == "/.well-known/security.txt":
            return _tx(method, url, 200, {**_HARDENED_HEADERS, "content-type": "text/plain"},
                       "Contact: mailto:security@app.test\nExpires: 2030-01-01T00:00:00Z\n")
        if path == "/robots.txt":
            return _tx(method, url, 200, {**_HARDENED_HEADERS, "content-type": "text/plain"},
                       "User-agent: *\nAllow: /\n")
        if path == "/upload":
            if method == "POST":
                return _tx(method, url, 400, {**_HARDENED_HEADERS, "content-type": "text/plain"},
                           "File type not allowed.")
            return _tx(method, url, 200, _HARDENED_HEADERS, _UPLOAD_FORM)
        return _tx(method, url, 404, _HARDENED_HEADERS, "<!doctype html><p>Not found</p>")


class _Wrapper:
    """Something in front of the app that sometimes answers instead of it."""

    def __init__(self, app: CleanApp | None = None) -> None:
        self.app = app or CleanApp()
        self.requests = 0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self.requests += 1
        url = merge_query(probe.url, probe.params)
        intercepted = self.intercept(probe, url)
        if intercepted is not None:
            return ProbeResult(probe, intercepted)
        return ProbeResult(probe, self.decorate(self.app.respond(probe)))

    def intercept(self, probe: ProbeRequest, url: str) -> HttpTransaction | None:
        return None

    def decorate(self, tx: HttpTransaction) -> HttpTransaction:
        return tx


_CF_HEADERS = {"server": "cloudflare", "cf-ray": "8a1b2c3d4e5f6a7b-AMS"}


def _cloudflare(tx: HttpTransaction) -> HttpTransaction:
    return HttpTransaction(tx.method, tx.url, tx.status_code,
                           {**tx.response_headers, **_CF_HEADERS}, tx.text, tx.elapsed_ms)


class CdnEdgeErrors(_Wrapper):
    """Cloudflare in front of an origin that refuses long URLs: the origin drops the
    connection and Cloudflare answers with its own 520 page and ``Retry-After: 60`` —
    exactly what produced 27 false "application errors" on NexusLine."""

    MAX_URL = 2048

    def intercept(self, probe: ProbeRequest, url: str) -> HttpTransaction | None:
        if len(url) <= self.MAX_URL:
            return None
        body = ("<!DOCTYPE html><html><head><title>app.test | 520: Web server is returning "
                "an unknown error</title><link rel='stylesheet' href='/cdn-cgi/styles/main.css'>"
                "</head><body><div id='cf-error-details'>Error code 520</div></body></html>")
        headers = {**_CF_HEADERS, "content-type": "text/html; charset=UTF-8",
                   "retry-after": "60", "cache-control": "private, max-age=0, no-store"}
        return _tx(probe.method, url, 520, headers, body)

    def decorate(self, tx: HttpTransaction) -> HttpTransaction:
        return _cloudflare(tx)


class RateLimited(_Wrapper):
    """An nginx limiter in front of the app: every ``every``-th request is refused —
    429 or a bare 503, sometimes with ``Retry-After``, sometimes without."""

    def __init__(self, app: CleanApp | None = None, every: int = 3) -> None:
        super().__init__(app)
        self.every = every
        self._n = 0

    def intercept(self, probe: ProbeRequest, url: str) -> HttpTransaction | None:
        self._n += 1
        if self._n % self.every:
            return None
        if (self._n // self.every) % 2:
            return _tx(probe.method, url, 429, {"server": "nginx", "content-type": "text/html"},
                       "<html><head><title>429 Too Many Requests</title></head>"
                       "<body><center><h1>429 Too Many Requests</h1></center>"
                       "<hr><center>nginx</center></body></html>")
        return _tx(probe.method, url, 503, {"server": "nginx", "content-type": "text/html"},
                   "<html><head><title>503 Service Temporarily Unavailable</title></head>"
                   "<body><center><h1>503 Service Temporarily Unavailable</h1></center>"
                   "<hr><center>nginx</center></body></html>")


#: Characters a strict WAF rule set treats as suspicious in a parameter value.
_WAF_SUSPICIOUS = set("'\"<>`;(){}[]|&$\\%\x00")


class WafBlocks(_Wrapper):
    """A WAF that blocks any request whose parameter values contain characters
    outside a conservative safe set, answering with its own block page."""

    def intercept(self, probe: ProbeRequest, url: str) -> HttpTransaction | None:
        if not any(set(v) & _WAF_SUSPICIOUS for v in _all_values(probe)):
            return None
        body = ("<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title>"
                "<link rel='stylesheet' href='/cdn-cgi/styles/cf.errors.css'></head><body>"
                "<div id='cf-error-details'><h1>Sorry, you have been blocked</h1>"
                "<p>You are unable to access app.test</p></div></body></html>")
        return _tx(probe.method, url, 403, {**_CF_HEADERS, "content-type": "text/html"}, body)

    def decorate(self, tx: HttpTransaction) -> HttpTransaction:
        return _cloudflare(tx)


class BotChallenge(_Wrapper):
    """Site-wide Cloudflare managed challenge: the app is never reached."""

    def intercept(self, probe: ProbeRequest, url: str) -> HttpTransaction | None:
        body = ("<!DOCTYPE html><html><head><title>Just a moment...</title></head><body>"
                "<div id='challenge-platform'>Checking your browser before accessing "
                "app.test.</div></body></html>")
        headers = {**_CF_HEADERS, "cf-mitigated": "challenge", "content-type": "text/html"}
        return _tx(probe.method, url, 403, headers, body)


class CatchAllShell(_Wrapper):
    """A single-page-app host: every path that is not an API route returns the same
    200 HTML shell, and the client-side router decides what to show. Its chunk names
    are content hashes, so they carry arbitrary digit runs; these two hold 1337 and
    1351, the products a fixed ``191*7`` / ``193*7`` oracle looks for."""

    SHELL = ("<!doctype html><html><head><title>App</title>"
             "<script src='/_next/static/chunks/app-9f1337ab.js'></script>"
             "<script src='/_next/static/chunks/main-c1351e0d.js'></script></head>"
             "<body><div id='__next'></div></body></html>")

    def intercept(self, probe: ProbeRequest, url: str) -> HttpTransaction | None:
        path = urlsplit(url).path or "/"
        if path in {"/api/items", "/.well-known/security.txt", "/robots.txt"}:
            return None
        return _tx(probe.method, url, 200, _HARDENED_HEADERS, self.SHELL)


class Soft404Echo(_Wrapper):
    """An Express-style app: unknown paths get ``Cannot GET <path>`` (a 404 that echoes
    the path), and the upload endpoint rejects every file but names it in the error.
    Nothing is stored or served — any "upload retrieved / executed" claim is false."""

    def intercept(self, probe: ProbeRequest, url: str) -> HttpTransaction | None:
        path = urlsplit(url).path or "/"
        if path == "/upload":
            if probe.method.upper() == "POST" and probe.files:
                (_, (filename, _content, _ctype)), = probe.files.items()
                return _tx("POST", url, 400, {**_HARDENED_HEADERS, "content-type": "text/plain"},
                           f"File type not allowed: {html.escape(str(filename))}")
            return _tx(probe.method, url, 200, _HARDENED_HEADERS, _UPLOAD_FORM)
        if path in {"/", "/search", "/api/items", "/.well-known/security.txt", "/robots.txt"}:
            return None
        return _tx(probe.method, url, 404, {**_HARDENED_HEADERS, "content-type": "text/html"},
                   f"<!doctype html><pre>Cannot {probe.method.upper()} {html.escape(path)}</pre>")


_UPLOAD_FORM = ("<!doctype html><html><body><form method='post' action='/upload' "
                "enctype='multipart/form-data'><input type='hidden' name='csrf' "
                "value='a1b2c3d4e5f6'><input type='file' name='file'><button>Upload</button>"
                "</form></body></html>")


class LoginWall(_Wrapper):
    """Signed-out visitors get the sign-in page for every page route (status 200), the
    way many apps redirect-render to login. The form is correct: it has a fresh CSRF
    token and posts to a login endpoint that always answers "invalid credentials"."""

    _n = 0

    def intercept(self, probe: ProbeRequest, url: str) -> HttpTransaction | None:
        path = urlsplit(url).path or "/"
        if path in {"/api/items", "/.well-known/security.txt", "/robots.txt"}:
            return None
        if probe.method.upper() == "POST" and path == "/login":
            return _tx("POST", url, 401, _HARDENED_HEADERS,
                       "<!doctype html><p>Invalid email or password.</p>")
        LoginWall._n += 1
        token = f"{LoginWall._n:08x}{'c0ffee':>6}"
        body = ("<!doctype html><html><body><h1>Sign in</h1>"
                "<form method='post' action='/login'>"
                f"<input type='hidden' name='csrf_token' value='{token}'>"
                "<input type='email' name='email' autocomplete='username'>"
                "<input type='password' name='password' autocomplete='current-password'>"
                "<button>Sign in</button></form></body></html>")
        return _tx(probe.method, url, 200, _HARDENED_HEADERS, body)


class RefusesFirstAttempt(_Wrapper):
    """A limiter that refuses the first attempt of every distinct request with 429 and
    ``Retry-After: 1`` and lets the same request through on its second try. Real
    limiters do this at the edge of a window. A scanner that drops refused probes
    tests nothing here; one that retries once tests everything."""

    def __init__(self, app: CleanApp | None = None) -> None:
        super().__init__(app)
        self._seen: set[tuple] = set()
        self.refused = 0

    def intercept(self, probe: ProbeRequest, url: str) -> HttpTransaction | None:
        key = (probe.method.upper(), url, tuple(sorted(probe.data.items())), probe.content,
               tuple(sorted(probe.headers.items())), tuple(sorted(probe.files)))
        if key in self._seen:
            return None
        self._seen.add(key)
        self.refused += 1
        return _tx(probe.method, url, 429,
                   {"server": "nginx", "content-type": "text/html", "retry-after": "1"},
                   "<html><head><title>429 Too Many Requests</title></head>"
                   "<body><center><h1>429 Too Many Requests</h1></center></body></html>")


_LOGIN_FORM = ("<!doctype html><html><body><h1>Sign in</h1>"
               "<form method='post' action='/login'>"
               "<input type='hidden' name='csrf_token' value='5f2b8c1e9a7d4036'>"
               "<input type='email' name='email' autocomplete='username'>"
               "<input type='password' name='password' autocomplete='current-password'>"
               "<button>Sign in</button></form></body></html>")
_RESET_FORM = ("<!doctype html><html><body><h1>Forgot your password?</h1>"
               "<form method='post' action='/forgot-password'>"
               "<input type='hidden' name='csrf_token' value='5f2b8c1e9a7d4036'>"
               "<input type='email' name='email'><button>Send reset link</button>"
               "</form></body></html>")


class AuthApp(CleanApp):
    """The clean app plus a sign-in form and a forgot-password form, both correct
    except for one thing: **nothing throttles them**. On its own this app is the
    positive control for the throttling checks (they must report it). Behind a rate
    limiter it is clean, and a throttling check that reports it there was handed a
    retried burst it should have seen refused."""

    def __init__(self) -> None:
        super().__init__()
        self._renders = 0

    def _fresh(self, form: str) -> str:
        # A new anti-CSRF token on every render, the way a correct app does it.
        self._renders += 1
        return form.replace("5f2b8c1e9a7d4036", f"{self._renders * 2654435761 % 2**64:016x}")

    def respond(self, probe: ProbeRequest) -> HttpTransaction:
        url = merge_query(probe.url, probe.params)
        path = urlsplit(url).path or "/"
        method = probe.method.upper()
        if path == "/login":
            if method == "POST":
                return _tx(method, url, 200, _HARDENED_HEADERS, self._fresh(
                    _LOGIN_FORM.replace("<button>", "<p>Invalid email or password.</p><button>")
                ))
            return _tx(method, url, 200, _HARDENED_HEADERS, self._fresh(_LOGIN_FORM))
        if path == "/forgot-password":
            if method == "POST":
                return _tx(method, url, 200, _HARDENED_HEADERS,
                           "<!doctype html><p>If that account exists, we have sent a reset "
                           "link to it.</p>")
            return _tx(method, url, 200, _HARDENED_HEADERS, self._fresh(_RESET_FORM))
        return super().respond(probe)


#: What the throttling checks report when nothing throttles. Any of these behind a
#: rate limiter means a retry hid the limiter from the check.
THROTTLE_ABSENCE_FINDINGS = frozenset({
    "missing-rate-limiting", "weak-lockout", "password-reset-rate-limit",
    "otp-no-rate-limit",
})

AUTH_ENDPOINTS = [*[BASE, f"https://{HOST}/api/items", f"https://{HOST}/search"],
                  f"https://{HOST}/login", f"https://{HOST}/forgot-password"]


ENVIRONMENTS: dict[str, Callable[[], object]] = {
    "plain": CleanApp,
    "cdn-edge-errors": CdnEdgeErrors,
    "rate-limited": RateLimited,
    # Every other request: lines the refusals up with the true/false probe pairs of the
    # boolean differentials (SQL, NoSQL, XPath), which a period of 3 does not.
    "rate-limited-alternate": lambda: RateLimited(every=2),
    "waf-blocks": WafBlocks,
    "bot-challenge": BotChallenge,
    "catch-all-shell": CatchAllShell,
    "soft-404-echo": Soft404Echo,
    "login-wall": LoginWall,
    "rate-limited-first-attempt": RefusesFirstAttempt,
    # Refuses everything: every comparison the checks make is limiter against limiter.
    "rate-limited-always": lambda: RateLimited(every=1),
}

INPUTS = [
    InjectableInput(url=f"https://{HOST}/search", method="GET",
                    location=InputLocation.QUERY, name="q", example_value="news"),
    InjectableInput(url=f"https://{HOST}/api/items", method="GET",
                    location=InputLocation.QUERY, name="limit", example_value="10"),
    InjectableInput(url=f"https://{HOST}/upload", method="POST",
                    location=InputLocation.FILE, name="file", example_value=""),
]

ENDPOINTS = [BASE, f"https://{HOST}/search", f"https://{HOST}/api/items"]


async def findings_in(environment: str, *, destructive: bool = False) -> list:
    """Run the check catalogue against ``environment``: the default (non-destructive)
    one, or with the destructive checks (login bursts, business logic) as well."""
    from detection.orchestrator import build_default_engine

    prober = ENVIRONMENTS[environment]()
    engine = build_default_engine(allow_destructive=destructive)
    return await engine.run(prober, list(INPUTS), list(ENDPOINTS))


async def destructive_findings(prober: object) -> list:
    """Run the catalogue with destructive checks on (the login, lockout and
    rate-limit checks) against ``prober``, over the auth app's endpoints."""
    from detection.orchestrator import build_default_engine

    engine = build_default_engine(allow_destructive=True)
    return await engine.run(prober, list(INPUTS), list(AUTH_ENDPOINTS))  # type: ignore[arg-type]
