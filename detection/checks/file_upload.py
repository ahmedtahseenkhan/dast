"""Active check: unrestricted file upload (CWE-434).

Uploads a harmless, uniquely-marked file whose type a correct uploader should
reject (PHP-as-text / HTML / SVG). Two-step proof, mirroring the other active
checks:

  1. **Upload** the file through the discovered multipart field.
  2. **Retrieve** it back from the app origin. If our marker comes back, the upload
     is both unrestricted *and* web-accessible — a real finding, not a guess.

If a ``.php`` probe is served with the marker but WITHOUT its ``<?php`` wrapper, the
server executed it → remote code execution, escalated to Critical. Nothing
executable is ever left behind: the payload only echoes its own marker.
"""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urljoin, urlsplit

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, ProbeRequest

from ..cvss import UNRESTRICTED_UPLOAD
from ..engine import Finding, Severity
from ..payloads.upload import UPLOAD_PROBES, marker_token
from ..responder import is_application
from .base import ActiveCheck

_REMEDIATION = (
    "Validate uploads by content, not just extension: allow-list expected MIME "
    "types, store files outside the web root under a random name, and serve them "
    "via a handler that forces a non-executable Content-Type and "
    "Content-Disposition: attachment."
)


class FileUploadCheck(ActiveCheck):
    check_id = "file-upload"
    name = "Unrestricted file upload"
    cwe = "CWE-434"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.HIGH
    cvss = UNRESTRICTED_UPLOAD

    def applies_to(self, inp: InjectableInput) -> bool:
        return inp.location == InputLocation.FILE

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        marker = marker_token(hashlib.sha1("|".join(inp.key).encode()).hexdigest()[:10])
        for probe in UPLOAD_PROBES:
            filename = f"{marker}{probe.ext}"
            body = probe.body_template.format(marker=marker)
            upload = ProbeRequest(
                method="POST",
                url=inp.url,
                data=dict(inp.siblings),
                files={inp.name: (filename, body, probe.content_type)},
                marker=marker,
            )
            result = await prober.send(upload)
            if not result.ok or result.transaction is None:
                continue
            resp = result.transaction.text
            if filename not in resp and marker not in resp:
                continue  # no sign the upload was accepted

            retrieved = await self._retrieve(inp.url, resp, filename, marker, prober)
            if retrieved is not None:
                served_text, url = retrieved
                executed = probe.ext == ".php" and "<?php" not in served_text
                severity = Severity.CRITICAL if executed else Severity.HIGH
                title = (
                    "Arbitrary file upload leading to code execution"
                    if executed
                    else "Arbitrary file upload"
                )
                return [
                    self._finding(
                        inp,
                        title=title,
                        severity=severity,
                        confidence=0.95,
                        evidence={
                            "uploaded_as": filename,
                            "retrieved_from": url,
                            "content_type": probe.content_type,
                            "executed": executed,
                            "note": "Uploaded file was retrieved back from the app origin.",
                        },
                    )
                ]

        return []

    async def _retrieve(
        self, action_url: str, resp_text: str, filename: str, marker: str, prober: Prober
    ) -> tuple[str, str] | None:
        """Find where the upload landed and fetch it back. Returns (body, url)."""
        action_host = urlsplit(action_url).netloc
        for candidate in self._candidate_urls(action_url, resp_text, filename):
            if urlsplit(candidate).netloc != action_host:
                continue  # never chase an upload URL off the authorized host
            got = await prober.send(ProbeRequest("GET", candidate))
            if not got.ok or got.transaction is None:
                continue
            tx = got.transaction
            # Only a successful response from the application can be the stored file.
            # A 404 page that echoes the requested path ("Cannot GET /uploads/<name>"),
            # a CDN error page or a WAF block contains the name without the file
            # existing at all.
            if not 200 <= tx.status_code < 300 or not is_application(tx):
                continue
            if marker in tx.text:
                return tx.text, candidate
        return None

    def _candidate_urls(self, action_url: str, resp_text: str, filename: str) -> list[str]:
        urls: list[str] = []
        # A path/URL mentioned in the response that ends in our filename.
        for m in re.findall(rf"([\w./\-]*{re.escape(filename)})", resp_text):
            urls.append(urljoin(action_url, m.lstrip()))
        # Common fallbacks relative to the upload endpoint.
        for rel in (filename, f"uploads/{filename}", f"../uploads/{filename}",
                    f"../../hackable/uploads/{filename}"):
            urls.append(urljoin(action_url, rel))
        seen: list[str] = []
        for u in urls:
            if u not in seen:
                seen.append(u)
        return seen

    def _finding(
        self,
        inp: InjectableInput,
        *,
        title: str,
        severity: Severity,
        confidence: float,
        evidence: dict,
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=title,
            severity=severity,
            confidence=confidence,
            cwe=self.cwe,
            target_url=inp.url,
            param=inp.name,
            location=str(inp.location),
            method="POST",
            owasp=self.owasp,
            evidence=evidence,
            remediation=_REMEDIATION,
            verified=True,
        )
