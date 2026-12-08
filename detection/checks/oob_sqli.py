"""Active check: out-of-band (blind) SQL injection (CWE-89).

When SQLi is blind — no error, no differential, no measurable delay — the last
resort is to make the *database* call home. These payloads (Oracle ``UTL_HTTP``,
PostgreSQL ``COPY…TO PROGRAM``, MySQL/MSSQL UNC path lookups) cause the DB server to
reach our collaborator.

A callback alone would not prove SQL: an application that fetches a URL found in its
input (SSRF) calls back too. So the token is never written next to the collaborator
base as one URL; it is joined on by SQL concatenation (or the shell inside
``COPY…TO PROGRAM``), and only a SQL context that executes the expression reaches
the token's URL (see ``payloads.sqli.oob_payloads``). The finding claims "a SQL
context issued the request", not "the database engine", which a callback cannot show.

HTTP-only collaborator caveat: today's OAST records HTTP callbacks, so the
HTTP-capable payloads (Oracle) fire directly; the UNC/DNS ones need the DNS-based
collaborator (PLAN §5). Everything points only at our own infrastructure.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from oast import Oast
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, expecting_delay, mutate

from ..attack import limited
from ..cvss import FULL_COMPROMISE
from ..engine import Severity
from ..payloads.sqli import oob_payloads
from ._oob import PROOF_SQL_CONCAT, LateCallbacks, await_callback
from .base import ActiveCheck, Finding, finding_for_input

_REMEDIATION = (
    "Use parameterized queries. Additionally, revoke the DB's ability to make "
    "outbound network calls (Oracle UTL_HTTP/UTL_TCP ACLs, PostgreSQL untrusted "
    "PL/perlu, xp_cmdshell/xp_dirtree on MSSQL) and egress-filter the DB host."
)


class OobSqlInjectionCheck(ActiveCheck):
    check_id = "sql-injection-oob"
    payload_limited = True  # tries only the policy's first N payloads (attack.limited)
    name = "SQL Injection (out-of-band / blind)"
    cwe = "CWE-89"
    owasp = "A03:2021 Injection"
    severity = Severity.CRITICAL
    cvss = FULL_COMPROMISE

    def __init__(self, oast: Oast, poll_attempts: int = 3, poll_delay: float = 0.25) -> None:
        self._oast = oast
        self.late = LateCallbacks(oast)
        self._attempts = poll_attempts
        self._delay = poll_delay

    def applies_to(self, inp: InjectableInput) -> bool:
        """Out-of-band (blind) SQL injection accepts the same wide set as the in-band
        SQLi check — query/body, path segments, JSON fields, cookies and headers.
        Any of these can reach a SQL statement, and the DNS/HTTP callback oracle
        proves the sink without needing an in-band response signal."""
        return inp.location in {
            InputLocation.QUERY,
            InputLocation.BODY,
            InputLocation.PATH,
            InputLocation.JSON_POINTER,
            InputLocation.COOKIE,
            InputLocation.HEADER,
        }

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        token, url = self._oast.new_probe()
        base = url.rsplit("/", 1)[0]
        host = urlsplit(url).netloc
        for payload in limited(oob_payloads(base, token, host)):
            await prober.send(expecting_delay(mutate(inp, payload)))

        interactions = await await_callback(
            self._oast, token, attempts=self._attempts, delay=self._delay
        )
        if not interactions:
            self.late.defer(token, lambda hits: self._report(inp, url, hits))
            return []
        return self._report(inp, url, interactions)

    def _report(self, inp: InjectableInput, url: str, interactions: list) -> list[Finding]:  # type: ignore[type-arg]
        first = interactions[0]
        return [
            finding_for_input(
                self,
                inp,
                title="Blind SQL injection — a SQL context issued an out-of-band request",
                confidence=0.97,
                evidence={
                    "oob_url": url,
                    "interactions": len(interactions),
                    "first_callback": {"method": first.method, "remote_addr": first.remote_addr},
                    "note": "The collaborator URL was assembled by SQL string "
                    "concatenation and never appears whole in the parameter, so only a "
                    "server-side SQL context that executed the expression could have "
                    "reached it — out-of-band proof of SQL injection. A callback alone "
                    "cannot show whether the database engine or a SQL-adjacent component "
                    "made the request, so the finding does not assert the engine.",
                    "oob": {"sink": "sql", "proof": PROOF_SQL_CONCAT},
                },
                remediation=_REMEDIATION,
                # No in-band transaction, but a callback only the scanner could
                # have triggered is a positive signal — verified by construction.
                verified=True,
                # Deliberately no transaction: this is a blind finding. The proof is
                # the collaborator callback, not any response the target returned, and
                # we sent several payloads without knowing which one fired. A request
                # that may not be the triggering one would mislead a reviewer trying to
                # reproduce it — the callback detail above is the honest evidence.
            )
        ]
