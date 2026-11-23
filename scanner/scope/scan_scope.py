"""Hold one scan to its own origins.

Scope rules and authorizations are global: every host anyone ever attested to stays
in them. A scan used to run against all of it, so a login token taken from one app
was sent to any other authorized app the crawl found a link to, and an API scan
followed a redirect onto a second customer's host. :class:`ScanScope` narrows the
global gate to the origins *this* scan was started with:

* its seed, and the additional origins named for it;
* the addresses its own authentication uses (login, verify, token endpoints);
* the endpoints the operator imported (an API definition, a mobile app's backends).

Everything else is refused with ``not_in_this_scan``, audited like any refusal, and
reported by the existing blocked-origin explanations, which offer to add the origin.
The global gates still apply on top: an origin listed here is reachable only while
it is in scope, authorized, and allowed by the egress policy.
"""

from __future__ import annotations

from collections.abc import Iterable

from .blocked import origin_of
from .errors import OutOfScopeError
from .manager import ScopeManager
from .models import Decision, ScopeConfig, ScopeDecision, host_of

_OTHER_SCHEME = {"http": "https", "https": "http"}


def _with_scheme_twin(origin: str) -> set[str]:
    """``origin`` plus its other-scheme twin when it is on a default port, so an
    http:// seed may follow the app's own upgrade to https:// (and back)."""
    out = {origin}
    scheme, _, rest = origin.partition("://")
    if ":" not in rest.rsplit("]", 1)[-1] and scheme in _OTHER_SCHEME:
        out.add(f"{_OTHER_SCHEME[scheme]}://{rest}")
    return out


class ScanScope(ScopeManager):
    """The global :class:`ScopeManager`, narrowed to one scan's origins.

    Rules, authorizations and the audit log are the global manager's own objects, so
    a grant made during the scan (a discovered token endpoint) is shared, and a
    scope change made through the API is seen at once.
    """

    def __init__(self, base: ScopeManager, origins: Iterable[str]) -> None:
        # No super().__init__: every piece of state is the base manager's.
        self._base = base
        self._audit = base.audit
        allowed: set[str] = set()
        for value in origins:
            origin = origin_of(value or "")
            if origin:
                allowed |= _with_scheme_twin(origin)
        self._origins = frozenset(allowed)

    # ----------------------------------------------------- shared with the base
    @property
    def config(self) -> ScopeConfig:
        return self._base.config

    @property
    def _config(self) -> ScopeConfig:  # type: ignore[override]
        return self._base.config

    @property
    def _authorizations(self):  # type: ignore[no-untyped-def,override]
        return self._base._authorizations

    @property
    def origins(self) -> frozenset[str]:
        return self._origins

    @property
    def base(self) -> ScopeManager:
        return self._base

    def set_config(self, config: ScopeConfig) -> None:
        self._base.set_config(config)

    def authorize(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self._base.authorize(*args, **kwargs)

    def restore_authorization(self, auth) -> None:  # type: ignore[no-untyped-def]
        self._base.restore_authorization(auth)

    def is_authorized(self, host: str) -> bool:
        return self._base.is_authorized(host)

    def authorizations(self):  # type: ignore[no-untyped-def]
        return self._base.authorizations()

    # ------------------------------------------------------------- narrowing
    def admits(self, url: str) -> bool:
        """Whether ``url``'s origin is one this scan was started with."""
        return origin_of(url) in self._origins

    def evaluate(self, url: str) -> ScopeDecision:
        decision = self._base.evaluate(url)
        if decision.allowed and not self.admits(url):
            return ScopeDecision(url, False, Decision.NOT_IN_SCAN, decision.matched_host)
        return decision

    def guard(self, url: str) -> ScopeDecision:
        decision = self._base.evaluate(url)
        if decision.allowed and not self.admits(url):
            reason = Decision.NOT_IN_SCAN.value
            self._audit.record(
                "request.blocked", target=host_of(url), url=url, reason=reason,
            )
            raise OutOfScopeError(url, reason)
        return self._base.guard(url)


def scan_origins(
    seed_url: str,
    additional_origins: Iterable[str] | None = None,
    auth_urls: Iterable[str | None] = (),
    imported_urls: Iterable[str | None] = (),
) -> list[str]:
    """The origins one scan may reach, in a stable order, each spelled once."""
    out: dict[str, None] = {}
    for url in (seed_url, *(additional_origins or ()), *auth_urls, *imported_urls):
        origin = origin_of(url or "")
        if origin:
            out[origin] = None
    return list(out)


__all__ = ["ScanScope", "scan_origins"]
