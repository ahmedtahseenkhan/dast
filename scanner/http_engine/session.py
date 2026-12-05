"""Keep an authenticated session alive across a long active pass — and, when it
cannot be kept, make the loss loud instead of silent.

A scan can log in, start testing, and then lose the session — a cookie times out, a
bearer token expires, or a probe trips a server-side logout. Everything sent after
that silently tests the *logged-out* application: an empty results set that looks
exactly like a clean bill of health. That is the most dangerous output a scanner can
produce, and it is what this class exists to prevent.

Two responsibilities:

  * **Recover** where possible. A form-login scan can re-authenticate and retry the
    probe, so a mid-scan timeout costs one retry rather than the rest of the scan.
  * **Report** where recovery is impossible. A static bearer token cannot be
    re-minted; when it expires there is nothing to do but stop trusting the results
    from that point on. The keeper records that the session was lost so the scan's
    coverage warnings can say so — the report must not read as "clean".

Detection was historically one signal — a 3xx redirect back to the login path, the
cookie-web-app case. That missed the API case entirely: an expired bearer token
returns ``401`` with a JSON body and no redirect, so nothing fired and the scan
reported COMPLETED after testing error pages. Detection now also covers ``401``, a
``WWW-Authenticate`` challenge, and a response body that is shaped like a login form.

It stays a thin ``Prober`` decorator, so scope enforcement is unchanged — every
request, including any re-auth, still goes through the guarded engine.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections import deque
from typing import Protocol, runtime_checkable
from urllib.parse import urljoin, urlsplit

from scanner.session_cookie import is_session_cookie
from scanner.transport import Prober, ProbeRequest, ProbeResult

from .auth import _LOGIN_FORM, FormLoginAuthenticator, FormLoginConfig
from .engine import GuardedHttpEngine

_REDIRECT = {301, 302, 303, 307, 308}


@runtime_checkable
class Reauthenticator(Protocol):
    """Something that can restore an authenticated session on the engine.

    Form login implements this by resubmitting credentials. Static-token auth does
    not — there is no way to refresh a fixed bearer token — so those scans pass no
    reauthenticator and the keeper runs in detect-and-warn mode only.
    """

    async def reauthenticate(self, engine: GuardedHttpEngine) -> bool: ...


class FormLoginReauthenticator:
    """Adapts :class:`FormLoginAuthenticator` to the reauthenticator protocol.

    ``refresh_after``: log in again this many seconds after the last login, before
    the session expires. A browser-login app may renew its token only from its own
    keep-alive and answer every page route 200 when signed out, so only an API call
    reveals the expiry, mid-pass (scan-reproducibility V16). None never refreshes,
    and neither does a session someone else logged into (cookie or browser state):
    there are no credentials to log in with again."""

    def __init__(self, login: FormLoginConfig, refresh_after: float | None = None) -> None:
        self._login = login
        self.login_path = urlsplit(login.login_url).path or "/"
        # The operator's own sign-out signals (FormLoginConfig), read by the keeper.
        self.signed_out_contains = login.signed_out_contains
        self.signed_out_redirect = login.signed_out_redirect
        reusable = not (login.session_cookie or login.browser_state)
        self._refresh_after = refresh_after if refresh_after and reusable else None
        self._last = time.monotonic()  # the scan logged in just before this was built

    def needs_refresh(self) -> bool:
        return (self._refresh_after is not None
                and time.monotonic() - self._last >= self._refresh_after)

    async def reauthenticate(self, engine: GuardedHttpEngine) -> bool:
        result = await FormLoginAuthenticator(self._login).authenticate(engine)
        self._last = time.monotonic()
        return result.success


def _matches(pattern: str, text: str) -> bool:
    """Case-insensitive text, or a regex written between slashes (``/sign.?in/``)."""
    if len(pattern) > 2 and pattern.startswith("/") and pattern.endswith("/"):
        try:
            return re.search(pattern[1:-1], text, re.IGNORECASE) is not None
        except re.error:
            return False
    return pattern.lower() in text.lower()


def signed_out_by_pattern(tx, contains: str | None, redirect: str | None) -> bool:  # type: ignore[no-untyped-def]
    """Whether a response matches the operator's sign-out signals: a redirect whose
    target contains ``redirect``, or a body that shows ``contains``."""
    if redirect and tx.status_code in _REDIRECT:
        if redirect.lower() in (tx.response_headers.get("location", "") or "").lower():
            return True
    return bool(contains) and _matches(contains or "", tx.text or "")


#: How many sign-outs are kept to name in the report.
_SIGN_OUTS_KEPT = 5


def _describe(probe: ProbeRequest) -> str:
    """``"METHOD /path"``: the endpoint a probe went to, without its query (which
    carries the payload)."""
    return f"{probe.method.upper()} {urlsplit(probe.url).path or '/'}"


def _answer(result: ProbeResult) -> str:
    """What a signed-out answer was: its status, and where a redirect sent it."""
    tx = result.transaction
    if tx is None:
        return "no response"
    location = tx.response_headers.get("location", "")
    if location:
        return f"{tx.status_code} → {urlsplit(location).path or '/'}"
    return str(tx.status_code)


#: Where each form on a page submits ("" when it has no action: the page itself).
_FORM_ACTION = re.compile(
    r"""<form\b(?:[^>]*?\baction\s*=\s*["']?([^"'\s>]*))?""", re.IGNORECASE)



def _login_shaped(url: str) -> bool:
    """Whether a URL names a login page (``/login``, ``/admin/login``, ``/signin``,
    ``/auth/…``): the hint used when no login path is configured."""
    path = urlsplit(url).path.lower()
    return any(p in path for p in ("/login", "/signin", "/auth/"))

class SessionKeeper:
    def __init__(
        self,
        inner: Prober,
        engine: GuardedHttpEngine,
        reauthenticator: Reauthenticator | None = None,
        *,
        login_path: str | None = None,
        max_reauths: int = 3,
        reauth_window: int = 500,
        max_total_reauths: int = 25,
        lost_threshold: int = 3,
    ) -> None:
        """
        ``reauthenticator`` — restores the session; ``None`` for un-refreshable auth
        (a static token), where the keeper only detects and warns.
        ``login_path`` — a path that is the login page itself, so a probe *of* it is
        not misread as a logged-out response. Taken from a form reauthenticator when
        not given explicitly.
        ``max_reauths`` / ``reauth_window`` — the session is given up as lost when it
        is signed out again after ``max_reauths`` renewals within ``reauth_window``
        probes: something in the probe stream keeps ending it, and logging in again
        would only loop. A scan signed out now and then is renewed whenever it needs
        to be. (A lifetime cap of 3 gave up a healthy session: a Next.js app
        was signed out three times in a two-hour scan, every re-login worked, and the
        fourth sign-out was not even tried.)
        ``max_total_reauths`` — a ceiling on the logins one scan may send, so a
        pathological target cannot draw hundreds of them.
        ``lost_threshold`` — how many logged-out signals a non-recoverable scan must
        see before it is declared lost. A single ``401`` can be a legitimately
        privileged endpoint; a pervasive one means the credential died.
        """
        self._inner = inner
        self._engine = engine
        self._reauth = reauthenticator
        self._login_path = login_path or getattr(reauthenticator, "login_path", None)
        self._max_reauths = max_reauths
        self._reauth_window = reauth_window
        self._max_total = max_total_reauths
        self._lost_threshold = lost_threshold
        self._reauths = 0  # logins sent after a sign-out signal
        self._probes = 0
        self._renewed_at: deque[int] = deque()  # probe numbers of genuine renewals
        self._logout_events = 0
        self._session_lost = False
        self._lost_reason: str | None = None
        self._scheduled_refresh_failed = False
        self._scheduled = 0
        self._previous = ""  # the probe sent before the current one
        self._sign_outs: list[dict[str, str]] = []
        self._refusing: dict[str, str] = {}
        #: Several probes are in flight at once (the active pass runs checks side by
        #: side). The first to see the session gone logs in under this lock; the
        #: others, finding ``_generation`` moved on, retry on the new session instead
        #: of each spending a login — which would have used up ``max_reauths`` and
        #: declared a live session lost.
        self._renewing = asyncio.Lock()
        self._generation = 0  # logins that succeeded

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        await self._refresh_if_due()
        self._probes += 1
        previous, self._previous = self._previous, _describe(probe)
        generation = self._generation
        result = await self._inner.send(probe)
        if not self._looks_logged_out(probe, result):
            return result
        endpoint = _describe(probe)
        if endpoint in self._refusing:
            return result  # it refused a freshly verified session too: not a sign-out

        self._logout_events += 1

        # No way to recover a static token — detect, warn once it is pervasive, and
        # return the result as-is (the check still sees the real response).
        if self._reauth is None:
            self._note_sign_out(endpoint, result, previous)
            if self._logout_events >= self._lost_threshold:
                self._lose("cannot_renew")
            return result
        if self._session_lost:
            return result

        async with self._renewing:
            if self._generation != generation:
                # Another probe found the session gone and logged in again while this
                # one was in flight, so the old session answered it. One retry on the
                # new session; no second login.
                return await self._retry(probe, endpoint)
            if self._session_lost:
                return result  # given up while this probe waited its turn

            while self._renewed_at and self._probes - self._renewed_at[0] >= self._reauth_window:
                self._renewed_at.popleft()
            if len(self._renewed_at) >= self._max_reauths:
                self._note_sign_out(endpoint, result, previous)
                self._lose("signed_out_repeatedly")
                return result
            if self._reauths >= self._max_total:
                self._note_sign_out(endpoint, result, previous)
                self._lose("login_limit")
                return result

            self._reauths += 1
            if not await self._reauth.reauthenticate(self._engine):
                # Re-auth failed outright — the credentials no longer work.
                self._note_sign_out(endpoint, result, previous)
                self._lose("relogin_failed")
                return result
            self._generation += 1
            retry = await self._retry(probe, endpoint)
            if endpoint in self._refusing:
                return retry
            # The session had really ended, and logging in again brought it back.
            self._renewed_at.append(self._probes)
            self._note_sign_out(endpoint, result, previous)
            return retry

    async def _retry(self, probe: ProbeRequest, endpoint: str) -> ProbeResult:
        """``probe`` once more, on the renewed session. Signed out again straight
        after a login the authenticator verified: the session is fine and this
        endpoint refuses it (an API route that wants a token, a page that sends
        everyone to the login). Not a sign-out, and no more logins are spent on it."""
        retry = await self._inner.send(probe)
        if self._looks_logged_out(probe, retry):
            self._refusing[endpoint] = _answer(retry)
        return retry

    def _lose(self, reason: str) -> None:
        if not self._session_lost:
            self._session_lost = True
            self._lost_reason = reason

    def _note_sign_out(self, endpoint: str, result: ProbeResult, previous: str) -> None:
        """Where a sign-out was noticed, what was answered, and the request sent just
        before it — the first suspect for what ended the session (with several probes
        in flight, the one sent most recently). The first few are kept for the
        report."""
        if len(self._sign_outs) < _SIGN_OUTS_KEPT:
            self._sign_outs.append({"noticed_on": endpoint, "answer": _answer(result),
                                    "after": previous})

    async def _refresh_if_due(self) -> None:
        """Renew a credential that is about to expire, *before* it does.

        An authenticator that knows its token's lifetime (OAuth2 from ``expires_in``,
        a dynamic token from its configured interval) exposes ``needs_refresh``.
        Acting on it turns an expiry from a recovered error into a non-event: without
        this, the credential dies mid-scan, one probe comes back 401, and that probe's
        check sees a logged-out response before the retry — so a configured refresh
        interval would be a setting that changed nothing.

        Scheduled refreshes are not charged against ``max_reauths``: that budget
        exists to stop a *failing* session from looping, and a long scan legitimately
        renews many times. A scheduled refresh that fails is terminal — the credential
        can no longer be minted, so the session is lost and we stop trying.
        """
        if self._reauth is None or self._scheduled_refresh_failed:
            return
        due = getattr(self._reauth, "needs_refresh", None)
        if due is None or not due():
            return
        async with self._renewing:
            if self._scheduled_refresh_failed or not due():
                return  # another probe renewed it while this one waited
            self._scheduled += 1
            if not await self._reauth.reauthenticate(self._engine):
                self._scheduled_refresh_failed = True
                self._lose("refresh_failed")
                return
            self._generation += 1

    def _is_login_path(self, path_or_url: str) -> bool:
        """Whether a path (or a redirect target) is the login page itself.

        A login page at the site root is common for SPAs, and ``"/"`` is a substring
        of every path: matched that way, every probe was "the login page" and every
        redirect "back to the login page" — detection was off and on at once.
        """
        if not self._login_path:
            return False
        path = urlsplit(path_or_url).path or "/"
        if self._login_path == "/":
            return path == "/"
        return self._login_path in path

    def _looks_logged_out(self, probe: ProbeRequest, result: ProbeResult) -> bool:
        tx = result.transaction
        if tx is None:
            return False
        # A request *to* the login page legitimately returns the login page.
        if self._is_login_path(probe.url):
            return False
        # A probe that sent its own credential (a payload in the session cookie, a
        # forged bearer token) is signed out by design: the session it replaced for
        # that one request is still valid. Read as a sign-out, each one cost a
        # re-login, and DVWA's PHPSESSID probes used all three, so the scan reported
        # the session lost and tested the rest logged out (proof run, 2026-11-16).
        if any(is_session_cookie(name) for name in probe.cookies) or any(
                name.lower() in ("authorization", "cookie") for name in probe.headers):
            return False

        # The operator's own description of a sign-out comes first: an app that answers
        # 200 with a "please sign in" page, or redirects somewhere not named login.
        if signed_out_by_pattern(
            tx, getattr(self._reauth, "signed_out_contains", None),
            getattr(self._reauth, "signed_out_redirect", None),
        ):
            return True

        # Redirect back to the login page — the cookie-web-app case.
        if tx.status_code in _REDIRECT:
            location = tx.response_headers.get("location", "")
            if self._is_login_path(location):
                return True
            # A redirect whose target is login-shaped by name, even without a
            # configured login path (e.g. /signin, /account/login).
            return any(p in location.lower() for p in ("/login", "/signin", "/auth/"))

        # The API case: the server explicitly says we are unauthenticated. 401 is the
        # unambiguous "not authenticated" status; a WWW-Authenticate challenge says
        # the same regardless of status. 403 is deliberately NOT treated as a logout
        # on its own — it routinely means "authenticated but forbidden", which is a
        # legitimate access-control result the scanner must not mask.
        if tx.status_code == 401:
            return True
        if "www-authenticate" in {k.lower() for k in tx.response_headers}:
            return True

        # A 2xx/403 body shaped like a login form means we were bounced to it. With the
        # login page known, only its own form says so: a signed-in page may carry a
        # password form of its own (change password, DVWA's brute-force and CAPTCHA
        # exercises), and reading those as the login page cost every re-login in a
        # DVWA scan, 725 times over (proof run, 2026-11-16).
        if tx.status_code in (200, 403) and _LOGIN_FORM.search(tx.text):
            if not self._login_path:
                # With no login page configured (a token or cookie scan), a login
                # form is a sign-out only where a signed-in page was asked for. The
                # login page shows its form to everyone, signed in or not: a local
                # app's /admin/login, requested by five checks, read as five
                # sign-outs, and the scan reported its valid token lost (2026-12-03).
                return not _login_shaped(probe.url)
            return any(self._is_login_path(urljoin(tx.url, action))
                       for action in _FORM_ACTION.findall(tx.text))
        return False

    @property
    def session_lost(self) -> bool:
        """True once the session was lost and could not be restored — the signal the
        scan surfaces as a coverage warning."""
        return self._session_lost

    @property
    def lost_reason(self) -> str | None:
        """Why the session was given up, once it was: ``relogin_failed`` (logging in
        again did not work), ``refresh_failed`` (a scheduled re-login did not work),
        ``signed_out_repeatedly`` (signed out again soon after each renewal),
        ``login_limit`` (the scan's login ceiling was reached) or ``cannot_renew``
        (a credential the scanner cannot renew stopped working)."""
        return self._lost_reason

    @property
    def sign_outs(self) -> list[dict[str, str]]:
        """The first sign-outs: where each was noticed, what was answered there, and
        the request sent just before it."""
        return [dict(s) for s in self._sign_outs]

    @property
    def refusing_endpoints(self) -> dict[str, str]:
        """Endpoints that answered as if signed out even straight after a verified
        login (``"GET /path"`` -> what they answered). They refuse this kind of
        session, so they were only ever tested as a signed-out caller."""
        return dict(self._refusing)

    @property
    def reauth_count(self) -> int:
        return self._reauths

    @property
    def renewals(self) -> dict[str, int]:
        """How often the session was renewed: after the app signed it out, and on
        schedule before it expired. Reported with the scan's result."""
        return {"after_sign_out": self._reauths, "scheduled": self._scheduled}
