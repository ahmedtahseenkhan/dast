"""Active check: out-of-band (blind) SQL injection (CWE-89).

When SQLi is blind — no error, no differential, no measurable delay — the last
resort is to make the *database* call home. These payloads (Oracle ``UTL_HTTP``,
PostgreSQL ``COPY…TO PROGRAM``, MySQL/MSSQL UNC path lookups) cause the DB server to
reach our collaborator; a callback with the right token is near-definitive proof.

HTTP-only collaborator caveat: today's OAST records HTTP callbacks, so the
HTTP-capable payloads (Oracle) fire directly; the UNC/DNS ones need the DNS-based
collaborator (PLAN §5). Everything points only at our own infrastructure.
"""

from __future__ import annotations

import asyncio
from urllib.parse import urlsplit

from oast import Oast
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..cvss import FULL_COMPROMISE
from ..engine import Severity
from ..payloads.sqli import oob_payloads
from .base import ActiveCheck, Finding, finding_for_input

_REMEDIATION = (
    "Use parameterized queries. Additionally, revoke the DB's ability to make "
    "outbound network calls (Oracle UTL_HTTP/UTL_TCP ACLs, PostgreSQL untrusted "
    "PL/perlu, xp_cmdshell/xp_dirtree on MSSQL) and egress-filter the DB host."
)


class OobSqlInjectionCheck(ActiveCheck):
    check_id = "sql-injection-oob"
    name = "SQL Injection (out-of-band / blind)"
    cwe = "CWE-89"
    owasp = "A03:2021 Injection"
    severity = Severity.CRITICAL
    cvss = FULL_COMPROMISE

    def __init__(self, oast: Oast, poll_attempts: int = 3, poll_delay: float = 0.25) -> None:
        self._oast = oast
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
        host = urlsplit(url).netloc
        for payload in oob_payloads(url, host):
            await prober.send(mutate(inp, payload))

        interactions = await self._await_callback(token)
        if not interactions:
            return []
        first = interactions[0]
        return [
            finding_for_input(
                self,
                inp,
                title="Blind SQL injection — database made an out-of-band callback",
                confidence=0.97,
                evidence={
                    "oob_url": url,
                    "interactions": len(interactions),
                    "first_callback": {"method": first.method, "remote_addr": first.remote_addr},
                    "note": "An injected SQL payload made the database contact a unique "
                    "collaborator URL — out-of-band proof of SQL injection.",
                },
                remediation=_REMEDIATION,
                # No in-band transaction, but a callback only the scanner could
                # have triggered is a positive signal — verified by construction.
                verified=True,
                # Deliberately no transaction: this is a blind finding. The proof is
                # the collaborator callback made by the database, not any response the
                # target returned, and we sent several payloads without knowing which
                # one fired. A request that may not be the triggering one would
                # mislead a reviewer trying to reproduce it — the callback detail
                # above is the honest evidence.
            )
        ]

    async def _await_callback(self, token: str):  # type: ignore[no-untyped-def]
        for attempt in range(self._attempts):
            hits = self._oast.poll(token)
            if hits:
                return hits
            if attempt < self._attempts - 1:
                await asyncio.sleep(self._delay)
        return self._oast.poll(token)
