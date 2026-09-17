"""Passive check: Flash content present (WSTG-CLNT-10, CWE-16, INFO).

Cross-site flashing abuses an embedded Flash object — a ``.swf`` loaded via
``<embed>``/``<object>``, especially one whose source or FlashVars are
attacker-influenced. Flash reached end-of-life in December 2020 and no current
browser executes it, so this is reported at **INFO**: the finding is that a legacy,
unmaintained plugin surface is still shipped, not that it is presently exploitable.

Precise by construction: fires only on an ``<embed>``/``<object>`` that references a
``.swf`` — a bare link to a ``.swf`` file is not flagged.
"""

from __future__ import annotations

import re

from scanner.transport import HttpTransaction

from ..cvss import NO_IMPACT
from ..engine import Finding, Severity
from .base import PassiveCheck

# <embed src="x.swf"> or <object ...><param name=movie value="x.swf"> / data="x.swf"
_FLASH_EMBED = re.compile(
    r"<embed[^>]+src\s*=\s*['\"][^'\"]+\.swf|"
    r"<object[^>]+data\s*=\s*['\"][^'\"]+\.swf|"
    r"""<param[^>]+name\s*=\s*['"]movie['"][^>]+value\s*=\s*['"][^'"]+\.swf""",
    re.IGNORECASE,
)


class FlashContentCheck(PassiveCheck):
    check_id = "flash-content-present"
    name = "Flash content present (cross-site flashing surface)"
    cwe = "CWE-16"
    owasp = "A06:2021 Vulnerable and Outdated Components"
    severity = Severity.INFO
    cvss = NO_IMPACT

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        match = _FLASH_EMBED.search(tx.text or "")
        if match is None:
            return []
        return [
            Finding(
                check_id=self.check_id,
                title="Embedded Flash (.swf) content present",
                severity=Severity.INFO,
                confidence=0.9,
                cwe=self.cwe,
                cvss=self.cvss,
                target_url=tx.url,
                location="body",
                method=tx.method,
                owasp=self.owasp,
                evidence={
                    "snippet": match.group(0)[:160],
                    "note": "The page embeds a Flash object. Flash is end-of-life "
                    "(2020) and unsupported by browsers; if the .swf source or its "
                    "FlashVars are user-influenced it was a cross-site-flashing vector. "
                    "Reported as INFO — remove the dead plugin surface.",
                },
                remediation=(
                    "Remove embedded Flash (.swf) content and any Flash fallback. It is "
                    "unmaintained, unexecutable in modern browsers, and legacy "
                    "attack surface."
                ),
                verified=True,  # the embed is in the markup
            )
        ]
