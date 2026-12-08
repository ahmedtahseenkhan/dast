"""Flow check: XML External Entity injection (CWE-611).

Targets endpoints that take POST bodies (the ones an XML parser is most likely to
sit behind) and replaces the body with an XXE document, sending it as
``application/xml``. Two proofs:

  * **In-band** — the payload resolves ``file:///etc/passwd`` into the response; if
    the /etc/passwd signature appears, the parser expanded an external entity.
  * **Out-of-band** — the payload makes the parser fetch our collaborator; a
    callback proves XXE even with no reflected output (needs an OAST collaborator).

Runs once per scan over the unique POST endpoints (bounded), so it's independent of
whether the crawler modelled the body as XML.
"""

from __future__ import annotations

from oast import Oast
from scanner.inputs import InjectableInput, canonical_endpoint
from scanner.transport import Prober, ProbeRequest, expecting_delay

from ..cvss import XXE
from ..engine import Finding, Severity
from ..payloads.traversal import PASSWD_SIG
from ..payloads.xxe import inband_file_read, oob_external_entity, oob_parameter_entity
from ._oob import LateCallbacks, await_callback
from .base import FlowCheck

_MAX_ENDPOINTS = 40
_XML_HEADERS = {"Content-Type": "application/xml", "Accept": "application/xml, */*"}

_REMEDIATION = (
    "Disable external entities and DTDs in the XML parser (e.g. set "
    "FEATURE_SECURE_PROCESSING, disallow-doctype-decl, or the language equivalent). "
    "Prefer a hardened parser configuration over input filtering."
)


class XxeCheck(FlowCheck):
    check_id = "xxe"
    name = "XML External Entity Injection"
    cwe = "CWE-611"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.HIGH
    cvss = XXE

    def __init__(self, oast: Oast | None = None, poll_attempts: int = 3,
                 poll_delay: float = 0.25) -> None:
        self._oast = oast
        self.late = LateCallbacks(oast) if oast is not None else None
        self._attempts = poll_attempts
        self._delay = poll_delay

    async def run(
        self, inputs: list[InjectableInput], endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        targets = self._post_endpoints(inputs)
        findings: list[Finding] = []
        for url in targets[:_MAX_ENDPOINTS]:
            finding = await self._probe_endpoint(url, prober)
            if finding is not None:
                findings.append(finding)
        return findings

    def _post_endpoints(self, inputs: list[InjectableInput]) -> list[str]:
        seen: list[str] = []
        for inp in inputs:
            if (inp.method or "GET").upper() != "POST":
                continue
            endpoint = canonical_endpoint(inp.url)
            if endpoint not in seen:
                seen.append(endpoint)
        return seen

    async def _probe_endpoint(self, url: str, prober: Prober) -> Finding | None:
        # In-band file read first — a self-contained proof needing no collaborator.
        res = await prober.send(
            ProbeRequest("POST", url, headers=_XML_HEADERS, content=inband_file_read())
        )
        if res.ok and res.transaction is not None and PASSWD_SIG.search(res.transaction.text):
            return self._finding(
                url,
                title="XXE — external entity resolved a local file (/etc/passwd)",
                severity=Severity.HIGH,
                confidence=0.95,
                evidence={"technique": "in-band file read", "signature": "root:*:0:0:"},
            )

        # Out-of-band, if we have a collaborator.
        if self._oast is None:
            return None
        token, oob = self._oast.new_probe()
        for make in (oob_external_entity, oob_parameter_entity):
            # Resolving the entity can hang on the fetch: no answer is expected, the
            # callback is the verdict (scanner/transport.py).
            await prober.send(expecting_delay(
                ProbeRequest("POST", url, headers=_XML_HEADERS, content=make(oob))
            ))
        interactions = await await_callback(
            self._oast, token, attempts=self._attempts, delay=self._delay
        )
        if interactions:
            return self._oob_finding(url, oob)
        if self.late is not None:
            self.late.defer(token, lambda hits: [self._oob_finding(url, oob)])
        return None

    def _oob_finding(self, url: str, oob: str) -> Finding:
        return self._finding(
            url,
            title="Blind XXE — parser made an out-of-band callback",
            severity=Severity.HIGH,
            confidence=0.97,
            evidence={"technique": "out-of-band", "oob_url": oob},
        )

    def _finding(
        self, url: str, *, title: str, severity: Severity, confidence: float, evidence: dict
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=title,
            severity=severity,
            confidence=confidence,
            cwe=self.cwe,
            target_url=url,
            location="body",
            method="POST",
            owasp=self.owasp,
            evidence={**evidence, "content_type": "application/xml"},
            remediation=_REMEDIATION,
            verified=True,
        )
