"""Site check: ASP.NET cookieless-session XSS (CWE-79).

Classic-ASP.NET "cookieless" sessions carry the session id in a URL path segment —
``/(S(<token>))/page.aspx``. IIS/ASP.NET reflects that token verbatim into generated
links and form actions, so an app running on an unpatched configuration reflects an
attacker-controlled path segment **unencoded** → reflected XSS with no query parameter
involved (which is why a normal parameter fuzzer misses it).

Method: only against endpoints that actually look like ASP.NET (Server/X-AspNet
headers, ``__VIEWSTATE``, or an ``.aspx``/``.asmx``/``.ashx`` path — checked from a
baseline fetch), inject a marker+breakout into a synthetic ``(S(...))`` segment and
confirm the raw breakout survives unencoded, then verify with a second breakout. GET
only, so nothing is changed.
"""

from __future__ import annotations

import re
import uuid
from urllib.parse import urlsplit, urlunsplit

from scanner.transport import Prober, ProbeRequest

from ..cvss import REFLECTED_XSS
from ..engine import Finding, Severity
from .base import SiteCheck

_ASPNET_MARKERS = re.compile(
    r"X-AspNet|__VIEWSTATE|__EVENTVALIDATION|ASP\.NET|Microsoft-IIS", re.IGNORECASE
)
_ASPNET_PATH = re.compile(r"\.(aspx|asmx|ashx|axd)(\?|$)", re.IGNORECASE)
_MAX_ENDPOINTS = 6

_REMEDIATION = (
    "Disable cookieless sessions (set <sessionState cookieless=\"UseCookies\"> and "
    "regenerateExpiredSessionId), keep the framework patched, and contextually encode "
    "any value reflected into links/form actions. Prefer cookie-based sessions with "
    "Secure/HttpOnly/SameSite."
)


#: The exact break-out substring that must survive unencoded in the response.
_NEEDLE = '")><svg onload=alert(1)>'


def _breakout(marker: str) -> str:
    # Cookieless tokens are normally alphanumeric; a surviving raw quote+tag proves the
    # segment is reflected without encoding.
    return f"{marker}abc{_NEEDLE}"


def _cookieless_url(base_url: str, payload: str) -> str:
    from urllib.parse import quote

    parts = urlsplit(base_url)
    seg = f"(S({quote(payload, safe='')}))"
    path = parts.path if parts.path.startswith("/") else "/" + parts.path
    new_path = f"/{seg}{path}"
    return urlunsplit((parts.scheme, parts.netloc, new_path, "", ""))


class AspxCookielessXssCheck(SiteCheck):
    check_id = "aspx-cookieless-xss"
    name = "ASP.NET cookieless session XSS"
    cwe = "CWE-79"
    owasp = "A03:2021 Injection"
    severity = Severity.HIGH
    cvss = REFLECTED_XSS

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        candidates = [base_url, *endpoints]
        for url in candidates:
            key = urlsplit(url)._replace(query="").geturl()
            if key in seen:
                continue
            seen.add(key)
            if len(seen) > _MAX_ENDPOINTS:
                break
            if not await self._looks_aspnet(url, prober):
                continue
            finding = await self._probe(url, prober)
            if finding is not None:
                findings.append(finding)
                break  # one confirmed cookieless XSS on the host is enough
        return findings

    async def _looks_aspnet(self, url: str, prober: Prober) -> bool:
        if _ASPNET_PATH.search(url):
            return True
        res = await prober.send(ProbeRequest("GET", url))
        if not res.ok or res.transaction is None:
            return False
        tx = res.transaction
        header_blob = " ".join(f"{k}:{v}" for k, v in tx.response_headers.items())
        return bool(_ASPNET_MARKERS.search(header_blob) or _ASPNET_MARKERS.search(tx.text or ""))

    async def _probe(self, url: str, prober: Prober) -> Finding | None:
        confirmations: list[str] = []
        proof = None
        for _ in range(2):
            marker = "dast" + uuid.uuid4().hex[:8]
            payload = _breakout(marker)
            probe_url = _cookieless_url(url, payload)
            res = await prober.send(ProbeRequest("GET", probe_url))
            if not res.ok or res.transaction is None:
                return None
            # The whole breakout, random marker included, must survive unencoded (an
            # encoded '&quot;' or '&lt;' means the app is safe). The marker is what
            # ties it to this request: the bare needle is on any page about XSS.
            if payload in (res.transaction.text or ""):
                confirmations.append(payload)
                proof = res.transaction
        if len(confirmations) < 2:
            return None
        return Finding(
            check_id=self.check_id,
            title="ASP.NET cookieless session XSS — path segment reflected unencoded",
            severity=Severity.HIGH,
            confidence=0.85,
            cwe=self.cwe,
            cvss=REFLECTED_XSS,
            target_url=url,
            location="path",
            method="GET",
            owasp=self.owasp,
            evidence={
                "technique": "cookieless (S(...)) path segment injection",
                "payloads": confirmations,
                # What a replay must show (see verify.py): the proving request's own
                # breakout, so a page that merely mentions the needle cannot pass.
                "verification_proof": confirmations[-1],
                "note": "Two independent break-outs injected into a cookieless session "
                "path segment reflected unencoded into the response.",
            },
            remediation=_REMEDIATION,
            transaction=proof,
            verified=True,
        )
