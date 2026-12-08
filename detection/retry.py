"""Retry a probe the target's rate limiter refused, once, and count the ones still lost.

Without this a throttled probe was simply dropped: the check got a 429 back, the
response classifier (correctly) refused to read a verdict off it, and the input was
never tested. On a rate-limited target that is silent under-coverage, the false
negative side of the same problem the classifier fixed on the false positive side.
The report said nothing, so a scan that tested a third of its inputs read as clean.

What counts as a refusal here is deliberately narrow: **429 Too Many Requests and 503
Service Unavailable** (nginx ``limit_req`` answers 503 by default). Those are the
statuses the HTTP engine itself backs off on, honouring ``Retry-After``, so the
retry is sent only after the wait the target asked for. A lockout page (423, or
"account locked" on a 200/403) is not retried: the lockout outlasts any retry, and
another login attempt only deepens it.

**Checks that observe throttling opt out** (``observes_throttling = True``). A
weak-lockout or missing-rate-limit check sends a burst *to see whether the target
refuses it*. Retrying the refusal away would hand it a clean burst and turn a
working rate limiter into a "no rate limiting" finding. Those checks get the raw
prober; every other check gets this one.

A circuit breaker stops retrying once :data:`GIVE_UP_AFTER` retries in a row were
refused again, since against a hard block every retry is a wasted request and
a doubled wait. The next probe that goes through first time re-arms it.

**A probe that got no answer at all** (a time-out, a dropped or refused connection)
was the same silent gap one step earlier: the check saw "no proof" and moved on. A
full scan of a deliberately vulnerable app missed its OS command injection in two of
four runs, both while the machine was under load, and found it every time alone. Such
a probe is sent once more, and one still unanswered is counted against its check, so
the report can say which tests ended without a verdict. A probe the scope gate refused
never left the process and is not retried: that is a safety decision, not a failure.
Nor is a probe marked ``expecting_delay`` (scanner/transport.py): a time-based payload
that makes the server sleep, or an out-of-band one, often gets no answer by design, and
resending it only doubles the wait (680 such re-sends in one scan of that app).
A second breaker stops these resends once :data:`UNANSWERED_GIVE_UP_AFTER` in a row
went unanswered again: a target that has gone dark (a firewall now dropping the
scanner's packets) would otherwise cost every probe the first wait plus the patient
one. The next probe that gets any answer re-arms it. A resend that comes back refused
by a rate limiter is handled like any other refusal.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from scanner.transport import RATE_LIMIT_STATUSES, Prober, ProbeRequest, ProbeResult

#: Statuses a rate limiter refuses with. The engine backs off on exactly these.
RETRY_STATUSES = RATE_LIMIT_STATUSES
#: Consecutive refused retries after which retrying stops paying for itself.
GIVE_UP_AFTER = 10
#: Consecutive resends that also went unanswered after which a target is taken to have
#: stopped answering: five in a row is over six minutes of silence at the patient wait.
UNANSWERED_GIVE_UP_AFTER = 5


@dataclass
class ThrottleStats:
    """Shared across every check of one scan, so the report states one total."""

    retried: int = 0
    recovered: int = 0
    lost: int = 0
    lost_by_check: dict[str, int] = field(default_factory=dict)
    #: Probes that got no answer (time-out, connection failure): sent again, answered
    #: then, and still unanswered (by check).
    unanswered_retried: int = 0
    unanswered_recovered: int = 0
    unanswered_lost: int = 0
    unanswered_by_check: dict[str, int] = field(default_factory=dict)
    #: Unanswered probes not sent again because the ones before them stayed unanswered
    #: (counted in ``unanswered_lost`` too).
    unanswered_not_resent: int = 0
    _consecutive_lost: int = 0
    _consecutive_unanswered: int = 0

    def merge(self, other: ThrottleStats) -> None:
        """Fold another pass's counts into this one (one total per scan)."""
        if other is self:
            return
        self.retried += other.retried
        self.recovered += other.recovered
        self.lost += other.lost
        for name, n in other.lost_by_check.items():
            self.lost_by_check[name] = self.lost_by_check.get(name, 0) + n
        self.unanswered_retried += other.unanswered_retried
        self.unanswered_recovered += other.unanswered_recovered
        self.unanswered_lost += other.unanswered_lost
        for name, n in other.unanswered_by_check.items():
            self.unanswered_by_check[name] = self.unanswered_by_check.get(name, 0) + n
        self.unanswered_not_resent += other.unanswered_not_resent

    def to_dict(self) -> dict:
        return {
            "retried": self.retried,
            "recovered": self.recovered,
            "lost": self.lost,
            "lost_by_check": dict(sorted(self.lost_by_check.items())),
            "unanswered_retried": self.unanswered_retried,
            "unanswered_recovered": self.unanswered_recovered,
            "unanswered_lost": self.unanswered_lost,
            "unanswered_by_check": dict(sorted(self.unanswered_by_check.items())),
            "unanswered_not_resent": self.unanswered_not_resent,
        }


def is_rate_limited(result: ProbeResult) -> bool:
    tx = result.transaction
    return tx is not None and tx.status_code in RETRY_STATUSES


#: The transport failures that mean the target did not answer: a time-out, a refused or
#: dropped connection, a server that closed without a reply. Not an error raised before
#: sending (an illegal header value, a bad URL), and not a scope refusal: neither ever
#: reached the target, and sending again changes nothing.
_NO_ANSWER = frozenset({
    "TimeoutException", "ConnectTimeout", "ReadTimeout", "WriteTimeout", "PoolTimeout",
    "ConnectError", "ReadError", "WriteError", "NetworkError", "RemoteProtocolError",
})


#: How long the resend of an unanswered probe may wait for its answer. The first send
#: had the engine's own limit (15 s). A target that runs one session's requests one at
#: a time — PHP holds a session's lock for the whole of each request — answers a fast
#: probe only after the slow ones queued ahead of it: one page that shelled out to
#: ``ping`` with a hostname-like payload took 16 s, and every probe behind it timed out
#: twice, under the same 15 s, until a command injection the check would have proven
#: in 0.03 s went unreported. Patience on the resend costs time only for probes that
#: already got nothing.
UNANSWERED_RESEND_TIMEOUT_S = 60.0


def patient(probe: ProbeRequest) -> ProbeRequest:
    """``probe``, allowed :data:`UNANSWERED_RESEND_TIMEOUT_S` (or its own longer limit)
    to be answered. The executor passes ``meta["timeout"]`` to the HTTP client."""
    current = probe.meta.get("timeout") or 0
    return replace(probe, meta={**probe.meta,
                                "timeout": max(float(current), UNANSWERED_RESEND_TIMEOUT_S)})


def is_unanswered(result: ProbeResult) -> bool:
    """No response came back because the target did not answer (see ``_NO_ANSWER``)."""
    if getattr(result, "transaction", None) is not None:
        return False
    kind = (getattr(result, "error", None) or "").split(":", 1)[0].strip()
    return kind in _NO_ANSWER


class RetryingProber:
    """A :class:`Prober` that resends a 429/503'd probe once.

    ``label`` names who the probes belong to (a check id, ``passive``,
    ``re-verification``) so a lost probe is reported against the check that lost it.
    """

    def __init__(self, inner: Prober, stats: ThrottleStats, label: str = "") -> None:
        self._inner = inner
        self.stats = stats
        self.label = label

    @property
    def inner(self) -> Prober:
        """The prober underneath, which does not retry."""
        return self._inner

    def for_label(self, label: str) -> RetryingProber:
        """The same retry policy and counters, reporting losses under ``label``."""
        return RetryingProber(self._inner, self.stats, label)

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        result = await self._inner.send(probe)
        if result.transaction is not None:
            self.stats._consecutive_unanswered = 0  # the target answers
        elif is_unanswered(result) and not probe.meta.get("expects_delay"):
            result = await self._resend_unanswered(probe, result)
        if not is_rate_limited(result):
            self.stats._consecutive_lost = 0
            return result
        if self.stats._consecutive_lost >= GIVE_UP_AFTER:
            # Retries have stopped recovering anything: count the loss, skip the resend.
            self._lose()
            return result
        self.stats.retried += 1
        # ScanStopped (deadline, budget, cancel) propagates: a retry is a real request
        # and is governed like one.
        again = await self._inner.send(probe)
        if is_rate_limited(again):
            self.stats._consecutive_lost += 1
            self._lose()
            return again
        self.stats._consecutive_lost = 0
        self.stats.recovered += 1
        return again

    async def _resend_unanswered(self, probe: ProbeRequest, first: ProbeResult) -> ProbeResult:
        """Send a probe that got no answer once more, with a longer wait
        (:func:`patient`); count it if it still gets none. Not sent again once
        :data:`UNANSWERED_GIVE_UP_AFTER` resends in a row got nothing either."""
        if self.stats._consecutive_unanswered >= UNANSWERED_GIVE_UP_AFTER:
            self.stats.unanswered_not_resent += 1
            self._lose_unanswered()
            return first
        self.stats.unanswered_retried += 1
        again = await self._inner.send(patient(probe))
        if is_unanswered(again):
            self.stats._consecutive_unanswered += 1
            self._lose_unanswered()
            return again
        if again.transaction is not None:
            self.stats._consecutive_unanswered = 0
        self.stats.unanswered_recovered += 1
        return again

    def _lose_unanswered(self) -> None:
        self.stats.unanswered_lost += 1
        key = self.label or "other"
        self.stats.unanswered_by_check[key] = self.stats.unanswered_by_check.get(key, 0) + 1

    def _lose(self) -> None:
        self.stats.lost += 1
        key = self.label or "other"
        self.stats.lost_by_check[key] = self.stats.lost_by_check.get(key, 0) + 1
