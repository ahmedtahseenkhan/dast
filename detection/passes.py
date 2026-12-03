"""How the detection passes share a scan's time, so a deadline never silently skips one.

The passes ran in a fixed order (passive, active, flow, site) and a stop anywhere ended
the scan. The active pass (every input against every check) is the long one, so a
time-limited scan never reached the flow checks (stored XSS, IDOR, authorization, DOM)
or the site checks (sensitive files, CORS, server configuration): an hour-long
scan of a GRC app reported fewer issue types than a two-minute one, and re-verification
never ran because the deadline had already passed (scan-reproducibility V3).

Now:

* **Order.** Passive, site, flow, active, then the *account* pass: the site checks
  that send bursts of logins or create accounts. Those can lock the scan's own account
  or trip the target's rate limiter, so nothing that needs the session runs after them.
* **Shares.** Passive, site and flow are bounded (one request per endpoint, a fixed set
  per host, capped samples); each may use a share of the time before it yields. The
  active sweep gets the rest, less a reserve for the account pass. The engine as a
  whole stops short of the scan deadline by a reserve for re-verification.
* **Catch-up.** A pass that yielded resumes from the unit it was in once every pass has
  had its turn, so a scan with time to spare still finishes everything. Only a scan
  that runs out of time is cut, and its result says which passes and how far they got.

Without a deadline (a test, an unbounded local run) there are no shares: the passes
simply run in this order.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from scanner.inputs import InjectableInput, canonical_endpoint
from scanner.transport import Prober, ProbeRequest, ProbeResult, ScanStopped

PASSIVE = "passive"
SITE = "site"
FLOW = "flow"
ACTIVE = "active"
ACCOUNT = "account"

#: The order passes take their turn; ACCOUNT always runs last, after any catch-up.
ORDER = (PASSIVE, SITE, FLOW, ACTIVE)

#: What one unit of each pass is, for the result ("27 of 153 inputs").
UNITS = {PASSIVE: "pages", SITE: "checks", FLOW: "checks", ACTIVE: "inputs",
         ACCOUNT: "checks"}

#: Share of the engine's time a bounded pass may use on its first turn.
_SHARE = {PASSIVE: 0.15, SITE: 0.10, FLOW: 0.25}
#: Held back for the account pass while the other passes run (only when it has checks).
_ACCOUNT_RESERVE = 0.10
#: Held back after the engine for re-verifying findings: this share, at most this long.
_REVERIFY_SHARE = 0.05
_REVERIFY_MAX_S = 300.0

#: Pass states in the result.
DONE = "done"
CUT = "cut"          # started, did not finish
NOT_RUN = "not_run"  # never started


def now() -> float:
    """The event loop's clock: the one the scan deadline is set on."""
    return asyncio.get_running_loop().time()


class PassTimeUp(ScanStopped):
    """The current pass used its share of the time. The scan goes on with the next."""

    def __init__(self) -> None:
        super().__init__("pass time share used")


class PassClock:
    """A prober wrapper that ends the current pass at its own deadline.

    Sits on top of the scan's governed prober, so the scan-wide deadline, request
    budget and cancel still apply underneath. ``tripped`` records that it refused a
    send since the last :meth:`start`: a check that swallows the exception (catches
    ``Exception`` around a send) still finishes early, and the engine must not count
    that unit as done.
    """

    def __init__(self, inner: Prober) -> None:
        self.inner = inner
        self.until: float | None = None
        self.tripped = False

    def start(self, until: float | None) -> None:
        self.until = until
        self.tripped = False

    def expired(self) -> bool:
        return self.until is not None and now() >= self.until

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if self.expired():
            self.tripped = True
            raise PassTimeUp()
        return await self.inner.send(probe)


_CHAIN_LINKS = ("_inner", "inner", "_prober", "prober", "_engine", "engine")


def _chain(prober: object, depth: int = 8) -> list[object]:
    """``prober`` and the wrappers under it (retry → pass clock → governor → …)."""
    out: list[object] = []
    seen: set[int] = set()
    queue = [prober]
    while queue and len(out) < depth:
        current = queue.pop(0)
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        out.append(current)
        queue.extend(getattr(current, name, None) for name in _CHAIN_LINKS)
    return out


def out_of_time(prober: object) -> bool:
    """Whether the current pass's share, or the scan itself, is out of time.

    The limits are enforced where a check *sends* (:class:`PassClock`, the governed
    prober), and a browser load sends nothing through them. A DOM check therefore ran
    past both: 136 page loads, the whole 120 s of a scan, with every input test left
    unrun — and on a slow server, hours past the scan's limit (2026-11-30). A check
    that does work outside the prober asks this before each piece of it."""
    for link in _chain(prober):
        if isinstance(link, PassClock) and link.expired():
            return True
        exhausted = getattr(link, "exhausted", None)
        if callable(exhausted) and exhausted():
            return True
    return False


def yield_pass(prober: object) -> None:
    """End this unit early without losing what it found: the engine keeps the
    returned findings, does not count the unit done, and runs it again in the
    catch-up turn (``LocalDetectionEngine._turn``). The same signal a refused send
    gives."""
    for link in _chain(prober):
        if isinstance(link, PassClock):
            link.tripped = True
            return


@dataclass
class PassRecord:
    """How far one pass got: ``done`` of ``total`` units (see :data:`UNITS`)."""

    name: str
    total: int
    done: int = 0
    started: bool = False
    #: Units past ``done`` that finished whole while an earlier one was still
    #: running (the active pass runs several at once). Complete and counted; not run
    #: again. ``done`` moves over them once the gap before them has closed.
    early: set[int] = field(default_factory=set)

    @property
    def finished(self) -> bool:
        return self.done >= self.total

    @property
    def state(self) -> str:
        if self.finished:
            return DONE
        return CUT if self.started else NOT_RUN

    def to_dict(self, done: int | None = None, total: int | None = None) -> dict[str, Any]:
        return {"pass": self.name, "state": self.state, "unit": UNITS[self.name],
                "done": self.done if done is None else done,
                "total": self.total if total is None else total}


class PassPlan:
    """When each pass must yield, given the scan's deadline (loop clock) or None."""

    def __init__(self, deadline: float | None, *, has_account: bool) -> None:
        self.start = now()
        self.deadline = deadline
        if deadline is None:
            self.engine_end: float | None = None
            self._span = 0.0
            self._account_reserve = 0.0
            return
        span = max(0.0, deadline - self.start)
        reverify = min(span * _REVERIFY_SHARE, _REVERIFY_MAX_S)
        self.engine_end = deadline - reverify
        self._span = max(0.0, self.engine_end - self.start)
        self._account_reserve = self._span * _ACCOUNT_RESERVE if has_account else 0.0

    def first_turn(self, name: str) -> float | None:
        """Deadline for a pass's first turn: its share from now, never into the
        account pass's reserve."""
        if self.engine_end is None:
            return None
        ceiling = self.engine_end - self._account_reserve
        share = _SHARE.get(name)
        return ceiling if share is None else min(ceiling, now() + share * self._span)

    def catch_up(self) -> float | None:
        """Deadline for resuming passes that yielded."""
        if self.engine_end is None:
            return None
        return self.engine_end - self._account_reserve

    def account(self) -> float | None:
        return self.engine_end


# ------------------------------------------------------------------ canonical order
#
# The order inputs reach the active pass decides which ones a deadline cuts, and the
# flow checks sample the first N inputs and endpoints. Both were in discovery order:
# the browser's XHR and prefetch order, which differs run to run, so two scans of the
# same app tested different subsets (scan-reproducibility V7). Sorting them makes the
# subset a function of what was found, not of when it was seen.

#: Inputs most likely to reach application logic first; request headers last.
_LOCATION_RANK = {"query": 0, "path": 1, "body": 2, "json_pointer": 3,
                  "xml_element": 4, "file": 5, "cookie": 6, "header": 7}


def endpoint_order_key(url: str) -> tuple[str, str, int, str, str]:
    """Shallow paths first, then alphabetical; the full URL breaks ties."""
    endpoint = canonical_endpoint(url)
    parts = urlsplit(endpoint)
    path = parts.path or "/"
    return (parts.scheme, parts.netloc, path.rstrip("/").count("/"), path, url)


def ordered_endpoints(endpoints: Iterable[str]) -> list[str]:
    return sorted(endpoints, key=endpoint_order_key)


def ordered_inputs(inputs: Iterable[InjectableInput]) -> list[InjectableInput]:
    """Inputs breadth-first across endpoints: every endpoint's first input before any
    endpoint's second, so a deadline leaves each endpoint tested at least once before
    it tests any one in depth. Within an endpoint, by location then name."""
    groups: dict[str, list[InjectableInput]] = {}
    for inp in inputs:
        groups.setdefault(canonical_endpoint(inp.url), []).append(inp)
    for group in groups.values():
        group.sort(key=lambda i: (_LOCATION_RANK.get(str(i.location), 8), i.name,
                                  i.method.upper(), i.url))
    endpoints = sorted(groups, key=endpoint_order_key)
    out: list[InjectableInput] = []
    depth = 0
    while True:
        layer = [groups[e][depth] for e in endpoints if depth < len(groups[e])]
        if not layer:
            return out
        out.extend(layer)
        depth += 1
