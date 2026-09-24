"""Flow check: a page-size parameter with no ceiling (CWE-770 / OWASP API4 —
Unrestricted Resource Consumption).

``GET /users?limit=20`` is a contract the client can renegotiate. If the server
honours whatever number it is handed, one request returns the entire table: a
database scan, a large serialization, and a response the size of the dataset. It is a
denial of service that costs the attacker a single request, and it is also the
quickest way to exfiltrate a whole collection through an endpoint that looks paginated
and therefore safe.

**Telling "no ceiling" from "not that many rows" is the whole problem**, and the
obvious test does not work. Comparing ``limit=1`` against ``limit=10000`` shows a
large jump for an endpoint capped at 100 rows, and for one whose table only holds
forty — both grow, neither is unbounded.

What separates them is whether the response keeps growing *after* any plausible
ceiling would have been hit. So the two probes are both large:

* ``limit=5000`` and ``limit=10000``.

If the second is about twice the first, the server was still honouring the value at
five thousand rows and there is no maximum. If they come back the same size, the
response stopped growing — because the server capped it, or because the data ran out —
and in neither case has anything been demonstrated. A small collection therefore
cannot produce a false positive, and neither can a correctly-clamped endpoint.

Read-only: two ``GET`` requests per candidate, and the upper bound is deliberately
10 000 rather than a million — enough to demonstrate that no ceiling exists when the
documented page size is 20 or 100, without the probe itself being the outage.
"""

from __future__ import annotations

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..cvss import MISSING_THROTTLING
from ..engine import Finding, Severity
from .base import FlowCheck

#: Parameter names that mean "how many rows". Names alone prove nothing — the
#: behavioural test below is what decides — so this can afford to be generous.
_PAGE_SIZE_NAMES = {
    "limit", "per_page", "perpage", "page_size", "pagesize", "pagelen",
    "count", "size", "max", "max_results", "maxresults", "num", "rows",
    "take", "first", "top", "results", "page_limit", "record_limit",
}

#: Two large values, one twice the other. Both are past any realistic default page
#: size, so a server that is still growing between them has no ceiling at all. The
#: upper bound is deliberately 10 000 rather than a million: enough to demonstrate the
#: absence of a maximum, not enough for the probe itself to be the outage.
_LARGE_A = 5_000
_LARGE_B = 10_000

#: Doubling the requested rows should roughly double the bytes. Well below 2.0 to
#: allow for a fixed envelope, gzip and variable row widths; well above 1.0 so a few
#: bytes of pagination metadata cannot trip it.
_GROWTH = 1.6

#: And the response must be substantial — 1.6× a 30-byte empty page is still nothing.
_MIN_LARGE_BYTES = 2_000

_MAX_CANDIDATES = 12

_REMEDIATION = (
    "Clamp the page size server-side: take the smaller of the requested value and a "
    "maximum the client cannot raise, and reject (or clamp) anything above it. Enforce "
    "it in the query, not only in the serializer — the cost is the database read, which "
    "has already happened by the time the response is trimmed."
)


def _is_page_size(inp: InjectableInput) -> bool:
    if inp.location != InputLocation.QUERY:
        return False
    name = inp.name.rsplit("/", 1)[-1].strip().lower()
    return name in _PAGE_SIZE_NAMES


class ApiPaginationLimitCheck(FlowCheck):
    """Probes query parameters that look like a page size, on read endpoints only."""

    check_id = "unbounded-page-size"
    name = "Page-size parameter has no server-side ceiling"
    cwe = "CWE-770"
    owasp = "API4:2023 Unrestricted Resource Consumption"
    severity = Severity.MEDIUM
    cvss = MISSING_THROTTLING

    async def run(
        self, inputs: list[InjectableInput], endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del endpoints
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()
        probed = 0
        for inp in inputs:
            if not _is_page_size(inp) or (inp.method or "GET").upper() != "GET":
                continue
            key = (inp.url, inp.name)
            if key in seen:
                continue
            seen.add(key)
            if probed >= _MAX_CANDIDATES:
                break
            probed += 1
            finding = await self._probe(inp, prober)
            if finding is not None:
                findings.append(finding)
        return findings

    async def _probe(self, inp: InjectableInput, prober: Prober) -> Finding | None:
        first = await prober.send(mutate(inp, str(_LARGE_A), marker="page-size-a"))
        if not first.ok or first.transaction is None:
            return None
        if not (200 <= first.transaction.status_code < 300):
            return None  # rejected already — a ceiling exists

        second = await prober.send(mutate(inp, str(_LARGE_B), marker="page-size-b"))
        if not second.ok or second.transaction is None:
            return None
        if not (200 <= second.transaction.status_code < 300):
            return None  # rejected the larger value — that *is* a ceiling

        small_bytes = len(first.transaction.text)
        large_bytes = len(second.transaction.text)
        if large_bytes < _MIN_LARGE_BYTES:
            return None  # too little came back to have demonstrated anything
        if small_bytes <= 0 or large_bytes / small_bytes < _GROWTH:
            # The response stopped growing between two large values: the server
            # capped it, or the collection ran out. Neither is unbounded, and
            # telling them apart is not this check's business.
            return None

        return Finding(
            check_id=self.check_id,
            title=f"'{inp.name}' has no server-side maximum",
            severity=self.severity,
            confidence=0.8,
            cwe=self.cwe,
            owasp=self.owasp,
            target_url=inp.url,
            method="GET",
            param=inp.name,
            location=str(inp.location),
            evidence={
                "parameter": inp.name,
                f"bytes_at_{_LARGE_A}": small_bytes,
                f"bytes_at_{_LARGE_B}": large_bytes,
                "growth": round(large_bytes / small_bytes, 1),
                "note": (
                    f"Asking for {_LARGE_A} rows returned {small_bytes} bytes and "
                    f"asking for {_LARGE_B} returned {large_bytes} — still growing at "
                    "five thousand rows, so there is no maximum a client cannot raise. "
                    "One request can return the whole collection: a database scan and "
                    "a response sized by the dataset rather than by the page."
                ),
                "verification": (
                    f"Request the endpoint with {inp.name}={_LARGE_B} and compare the "
                    f"row count with {inp.name}={_LARGE_A}."
                ),
            },
            remediation=_REMEDIATION,
            transaction=second.transaction,
            # Observed behaviour at two points on a live endpoint.
            verified=True,
        )
