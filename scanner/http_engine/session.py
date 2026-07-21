"""Keep an authenticated session alive across a long active pass.

A scan can log in, start testing, and then lose the session — it times out, or a
probe trips a server-side logout. Everything after that silently tests the *login
page* instead of the app, producing empty results (exactly the failure we hit
scanning DVWA). ``SessionKeeper`` wraps the :class:`Prober` the detection layer
uses: when a response looks like a logged-out redirect to the login page, it
re-authenticates (bounded, to avoid loops) and retries the probe once.

It stays a thin ``Prober`` decorator, so scope enforcement is unchanged — every
request, including the re-auth, still goes through the guarded engine.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from scanner.transport import Prober, ProbeRequest, ProbeResult

from .auth import FormLoginAuthenticator, FormLoginConfig
from .engine import GuardedHttpEngine

_REDIRECT = {301, 302, 303, 307, 308}


class SessionKeeper:
    def __init__(
        self,
        inner: Prober,
        engine: GuardedHttpEngine,
        login: FormLoginConfig,
        *,
        max_reauths: int = 3,
    ) -> None:
        self._inner = inner
        self._engine = engine
        self._login = login
        self._login_path = urlsplit(login.login_url).path or "/"
        self._max_reauths = max_reauths
        self._reauths = 0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        result = await self._inner.send(probe)
        if self._reauths >= self._max_reauths or not self._looks_logged_out(probe, result):
            return result
        if await self._reauthenticate():
            return await self._inner.send(probe)  # retry once with a fresh session
        return result

    def _looks_logged_out(self, probe: ProbeRequest, result: ProbeResult) -> bool:
        tx = result.transaction
        if tx is None:
            return False
        # Don't treat a request to the login page itself as "logged out".
        if self._login_path in urlsplit(probe.url).path:
            return False
        if tx.status_code in _REDIRECT:
            location = tx.response_headers.get("location", "")
            return self._login_path in location
        return False

    async def _reauthenticate(self) -> bool:
        self._reauths += 1
        result = await FormLoginAuthenticator(self._login).authenticate(self._engine)
        return result.success

    @property
    def reauth_count(self) -> int:
        return self._reauths
