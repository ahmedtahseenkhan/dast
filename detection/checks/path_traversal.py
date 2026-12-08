"""Active check: path traversal / local file inclusion (CWE-22).

Detection: inject traversal sequences and look for the /etc/passwd signature that
was NOT present in the baseline. Verification: a *second, differently-encoded*
payload must also leak the signature — one leak could be a fluke, two independent
encodings leaking the same system file is proof.
"""

from __future__ import annotations

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..attack import limited
from ..cvss import REMOTE_FILE_READ
from ..engine import Severity
from ..payloads.traversal import PASSWD_SIG, TRAVERSALS
from .base import ActiveCheck, Finding, finding_for_input

_REMEDIATION = (
    "Never pass user input to filesystem paths. Resolve the canonical path and "
    "verify it stays within an allow-listed base directory; prefer opaque IDs "
    "mapped server-side to files."
)


class PathTraversalCheck(ActiveCheck):
    check_id = "path-traversal"
    payload_limited = True  # tries only the policy's first N payloads (attack.limited)
    name = "Path Traversal / Local File Inclusion"
    cwe = "CWE-22"
    owasp = "A01:2021 Broken Access Control"
    severity = Severity.HIGH
    cvss = REMOTE_FILE_READ

    def applies_to(self, inp: InjectableInput) -> bool:
        """Path traversal accepts query/body plus path segments and JSON fields — the
        classic ``?file=`` sink, a filename in a path segment (``/download/{name}``)
        or a JSON ``path`` field all reach the same filesystem read. Cookies/headers
        are excluded: they seldom name a file to open, so probing them there is noise."""
        return inp.location in {
            InputLocation.QUERY,
            InputLocation.BODY,
            InputLocation.PATH,
            InputLocation.JSON_POINTER,
        }

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        base = await prober.send(mutate(inp, inp.example_value or "index"))
        base_text = base.transaction.text if base.ok and base.transaction else ""
        if PASSWD_SIG.search(base_text):
            return []  # already leaking → can't attribute to our payload

        hits: list[str] = []
        for payload in limited(TRAVERSALS):
            r = await prober.send(mutate(inp, payload))
            if r.ok and r.transaction and PASSWD_SIG.search(r.transaction.text):
                hits.append(payload)
                if len(hits) >= 2:  # detection + verification
                    return [
                        finding_for_input(
                            self,
                            inp,
                            title="Path traversal — system file (/etc/passwd) disclosed",
                            confidence=0.9,
                            evidence={
                                "payloads": hits,
                                "signature": "root:*:0:0: (/etc/passwd)",
                                "note": "Two independent traversal encodings leaked the file.",
                            },
                            remediation=_REMEDIATION,
                            # The second leaking encoding — the response that confirms
                            # it, with /etc/passwd contents in its body.
                            transaction=r.transaction,
                        )
                    ]
        return []
