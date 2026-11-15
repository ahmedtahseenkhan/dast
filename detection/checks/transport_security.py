"""Passive checks: insecure transport and secrets exposed in URLs.

  * plaintext HTTP access (no TLS),
  * mixed content — an HTTPS page pulling sub-resources or posting forms over HTTP,
  * credentials/secrets carried in the URL (userinfo or password-like query params).
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, Prober

from ..cvss import MINOR_EXPOSURE, PASSIVE_INTERCEPTION
from ..engine import Finding, RiskClass, Severity
from ._reader_text import page_markup
from .base import FlowCheck, PassiveCheck

_HTTP_FORM_ACTION = re.compile(
    r"""<form\b[^>]*\baction\s*=\s*['"]?(http://[^'"\s>]+)""", re.IGNORECASE
)
# Mixed content is a *sub-resource* the page loads over HTTP. A navigation link
# (<a href="http://…">) or a canonical/alternate <link> loads nothing, so only
# elements that fetch are read: src/srcset on media, frames, scripts and image inputs,
# <object data>, and <link> whose rel loads a resource.
_SRC_ELEMENTS = re.compile(
    r"<(?:script|img|iframe|frame|audio|video|source|track|embed|input)\b([^>]*)>",
    re.IGNORECASE,
)
_OBJECT_ELEMENT = re.compile(r"<object\b([^>]*)>", re.IGNORECASE)
_LINK_ELEMENT = re.compile(r"<link\b([^>]*)>", re.IGNORECASE)
_HTTP_ATTR = {
    name: re.compile(rf"""\b{name}\s*=\s*['"]?([^'">]*)""", re.IGNORECASE)
    for name in ("src", "srcset", "data", "href", "rel")
}
_LOADING_RELS = frozenset({"stylesheet", "icon", "shortcut", "apple-touch-icon", "mask-icon",
                           "preload", "modulepreload", "prefetch", "manifest"})


def _attr(attrs: str, name: str) -> str:
    m = _HTTP_ATTR[name].search(attrs)
    return m.group(1).strip() if m else ""


def _http_urls(value: str) -> list[str]:
    return [u.rstrip(",") for u in value.split() if u.lower().startswith("http://")]


def _mixed_resources(markup: str) -> list[str]:
    found: list[str] = []
    for m in _SRC_ELEMENTS.finditer(markup):
        found += _http_urls(_attr(m.group(1), "src")) + _http_urls(_attr(m.group(1), "srcset"))
    for m in _OBJECT_ELEMENT.finditer(markup):
        found += _http_urls(_attr(m.group(1), "data"))
    for m in _LINK_ELEMENT.finditer(markup):
        if set(_attr(m.group(1), "rel").lower().split()) & _LOADING_RELS:
            found += _http_urls(_attr(m.group(1), "href"))
    return list(dict.fromkeys(found))


def _redirects_to_https(tx: HttpTransaction) -> bool:
    if not 300 <= tx.status_code < 400:
        return False
    location = next((v for k, v in (tx.response_headers or {}).items()
                     if k.lower() == "location"), "")
    return location.lower().startswith("https://")
_SECRET_PARAMS = {"password", "passwd", "pwd", "pass", "secret", "token", "apikey", "api_key"}
# Session-identifier parameter names. A session id in the URL leaks the live session
# via browser history, proxy/server logs, and the Referer header — WSTG-SESS-04.
_SESSION_PARAMS = {
    "sid", "sessid", "sessionid", "session_id", "session", "jsessionid", "phpsessid",
    "aspsessionid", "asp.net_sessionid", "auth", "authtoken", "auth_token",
    "access_token", "sessiontoken", "session_token",
}


_SECRET_URL_REMEDIATION = (
    "Never place credentials or secrets in URLs — they land in browser history, proxy "
    "and server logs, and Referer headers. Use POST bodies or Authorization headers "
    "over HTTPS."
)


class InsecureTransportCheck(PassiveCheck):
    check_id = "insecure-transport"
    name = "Insecure transport"
    cwe = "CWE-319"
    owasp = "A02:2021 Cryptographic Failures"
    cvss = PASSIVE_INTERCEPTION

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        parts = urlsplit(tx.url)
        findings: list[Finding] = []
        if parts.scheme == "http":
            # An http URL that only redirects to https (Cloudflare "Always Use HTTPS",
            # a server redirect) serves nothing in the clear. HSTS is security-headers'
            # question; this one is whether the site is *used* over plaintext.
            if _redirects_to_https(tx):
                return []
            findings.append(
                self._finding(
                    tx,
                    "Access using insecure protocol",
                    {"url": tx.url},
                    "Serve the site exclusively over HTTPS and redirect HTTP to HTTPS "
                    "with HSTS enabled.",
                )
            )
        elif parts.scheme == "https":
            markup = page_markup(tx)  # the page's elements, not strings inside scripts
            mixed_forms = _HTTP_FORM_ACTION.findall(markup)
            mixed_res = _mixed_resources(markup)
            if mixed_forms:
                findings.append(
                    self._finding(
                        tx,
                        "Mismatching protocol for sending forms",
                        {"http_form_actions": mixed_forms[:10]},
                        "Point form actions at HTTPS endpoints; a plaintext POST from a "
                        "secure page exposes submitted data.",
                    )
                )
            if mixed_res:
                findings.append(
                    self._finding(
                        tx,
                        "Mixed content — insecure resources on a secure page",
                        {"http_resources": mixed_res[:10]},
                        "Load all sub-resources over HTTPS; browsers may block or "
                        "downgrade mixed content.",
                    )
                )
        return findings

    def _finding(
        self, tx: HttpTransaction, title: str, evidence: dict, remediation: str
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=title,
            severity=Severity.LOW,
            confidence=0.9,
            cwe=self.cwe,
            target_url=tx.url,
            location="transport",
            method=tx.method,
            owasp=self.owasp,
            evidence=evidence,
            remediation=remediation,
            verified=True,  # the scheme / markup is what it is
        )


class SecretInUrlCheck(PassiveCheck):
    check_id = "secret-in-url"
    name = "Sensitive data in URL"
    cwe = "CWE-598"
    owasp = "A04:2021 Insecure Design"
    cvss = MINOR_EXPOSURE

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        parts = urlsplit(tx.url)
        reasons: dict[str, object] = {}
        if "@" in parts.netloc and ":" in parts.netloc.split("@")[0]:
            reasons["userinfo"] = "credentials embedded in URL authority"
        params = parse_qsl(parts.query, keep_blank_values=True)
        leaked = [k for k, v in params if k.lower() in _SECRET_PARAMS and v]
        sessions = [k for k, v in params if k.lower() in _SESSION_PARAMS and v]
        if leaked:
            reasons["secret_parameters"] = leaked
        if sessions:
            reasons["session_parameters"] = sessions
        if not reasons:
            return []
        title = (
            "URL contains a session identifier"
            if sessions and not leaked
            else "URL contains a credential or secret"
        )
        return [
            Finding(
                check_id=self.check_id,
                title=title,
                severity=Severity.LOW,
                confidence=0.85,
                cwe=self.cwe,
                target_url=tx.url,
                location="url",
                method=tx.method,
                owasp=self.owasp,
                evidence=reasons,
                remediation=_SECRET_URL_REMEDIATION,
                verified=True,  # the parameter is in the URL
            )
        ]


def _masked(value: str) -> str:
    """Enough of the value to find it in the link, not enough to use it."""
    value = value.strip()
    return f"{value[:3]}…" if len(value) > 4 else "…"


class SecretInLinkCheck(FlowCheck):
    """Credentials and session ids in the query strings the application links to.

    :class:`SecretInUrlCheck` reads the URL it fetched, and the passive pass fetches
    each page by its canonical endpoint, without the query string: its query branch
    never ran in a real scan (checks-config-passive-recon.md). The crawler records
    every query parameter of the app's own links and GET forms as an input, with the
    value it carried. A secret there is in the URL whoever follows it, so this reads
    the inputs and sends nothing.
    """

    check_id = SecretInUrlCheck.check_id
    name = "Sensitive data in the application's links"
    cwe = SecretInUrlCheck.cwe
    owasp = SecretInUrlCheck.owasp
    severity = Severity.LOW
    risk_class = RiskClass.PASSIVE
    cvss = MINOR_EXPOSURE

    async def run(self, inputs: list[InjectableInput], endpoints: list[str],
                  prober: Prober) -> list[Finding]:
        del endpoints, prober
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()
        for inp in inputs:
            name = inp.name.lower()
            if inp.location != InputLocation.QUERY or not inp.example_value:
                continue
            kind = ("secret_parameters" if name in _SECRET_PARAMS
                    else "session_parameters" if name in _SESSION_PARAMS else None)
            if kind is None or (inp.url, name) in seen:
                continue
            seen.add((inp.url, name))
            findings.append(Finding(
                check_id=self.check_id,
                title=("URL contains a session identifier" if kind == "session_parameters"
                       else "URL contains a credential or secret"),
                severity=self.severity,
                confidence=0.85,
                cwe=self.cwe,
                target_url=inp.url,
                param=inp.name,
                location="query",
                method=inp.method,
                owasp=self.owasp,
                evidence={kind: [inp.name], "value_sample": _masked(inp.example_value),
                          "seen_in": "a link or GET form the application serves"},
                remediation=_SECRET_URL_REMEDIATION,
                verified=True,  # the parameter and its value are in the app's own URL
            ))
        return findings
