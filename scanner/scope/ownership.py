"""Target ownership verification — proving a user controls the host they want scanned.

The authorization gate records *who* said a target may be scanned; this module lets
the platform check the claim technically. The user is issued a random token and
publishes it in one of two places we can read back:

  * **DNS**: a TXT record at ``_novascan.<host>`` (or, for operators who cannot add
    a subdomain label, at ``<host>`` itself) whose value is the token, or
  * **HTTP**: the file ``https://<host>/.well-known/novascan-verify.txt`` containing
    the token on a line of its own.

:func:`verify` is a pure orchestration over two injectable I/O callables — a TXT
resolver and an HTTP fetcher — so tests exercise every branch without the network.
The defaults use dnspython (lazily imported; a soft dependency) and httpx with a
short timeout, never follow redirects (a redirect to a host the claimant *does* own
would otherwise vouch for one they don't), and refuse hosts the egress policy bans.
``verify`` never raises: a failure is a ``VerificationResult`` with ``ok=False`` and
a human-readable ``detail``.
"""

from __future__ import annotations

import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

TOKEN_PREFIX = "novascan-verify="
DNS_LABEL = "_novascan"
WELL_KNOWN_PATH = "/.well-known/novascan-verify.txt"
METHODS = ("dns", "http")

_FETCH_TIMEOUT = 5.0
_DNS_TIMEOUT = 5.0
_MAX_BODY = 64 * 1024

#: ``async fetch(url) -> (status_code, body_text)``
FetchFn = Callable[[str], Awaitable[tuple[int, str]]]
#: ``async resolve_txt(name) -> [record, ...]`` — empty on NXDOMAIN / error.
ResolveFn = Callable[[str], Awaitable[list[str]]]


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    method: str
    detail: str


# ------------------------------------------------------------------ pure helpers
def normalise_host(host: str) -> str | None:
    """Lowercased bare hostname, or None if ``host`` is empty or unparseable.

    Accepts a bare host or a URL; strips scheme, port, path and trailing dot.
    """
    raw = (host or "").strip()
    if not raw:
        return None
    if "://" in raw:
        try:
            raw = urlsplit(raw).hostname or ""
        except ValueError:
            return None
    else:
        raw = raw.split("/", 1)[0]
        if raw.count(":") == 1:  # host:port (not an IPv6 literal)
            raw = raw.split(":", 1)[0]
    raw = raw.lower().rstrip(".")
    if not raw or any(c.isspace() for c in raw) or "/" in raw:
        return None
    return raw


def issue_token(host: str) -> str:
    """A fresh, unguessable token for ``host`` (``novascan-verify=<random>``).

    ``host`` is validated (raises ``ValueError`` when unusable) but the token itself
    is independent of it: the binding is the DNS name / URL it must be published at.
    """
    if normalise_host(host) is None:
        raise ValueError(f"cannot issue a verification token for host {host!r}")
    return f"{TOKEN_PREFIX}{secrets.token_urlsafe(24)}"


def dns_record_name(host: str) -> str:
    """Where the TXT record is expected: ``_novascan.<host>``."""
    return f"{DNS_LABEL}.{normalise_host(host) or host}"


def expected_dns_record(host: str, token: str) -> str:
    """The TXT record the user must publish, as ``name TXT "value"`` for display."""
    return f'{dns_record_name(host)} TXT "{token}"'


def expected_http_url(host: str) -> str:
    return f"https://{normalise_host(host) or host}{WELL_KNOWN_PATH}"


def _token_valid(token: str) -> bool:
    return token.startswith(TOKEN_PREFIX) and len(token) > len(TOKEN_PREFIX)


def _matches(token: str, values: list[str]) -> bool:
    wanted = token.strip()
    for value in values:
        for line in value.splitlines():
            if line.strip().strip('"').lstrip("﻿") == wanted:
                return True
    return False


# ------------------------------------------------------------------ default I/O
async def _default_resolve_txt(name: str) -> list[str]:
    try:
        import dns.asyncresolver  # lazy: soft dependency
    except ImportError:
        return []
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = _DNS_TIMEOUT
    try:
        answer = await resolver.resolve(name, "TXT")
    except Exception:  # noqa: BLE001 — NXDOMAIN / NoAnswer / timeout all mean "absent"
        return []
    records: list[str] = []
    for rdata in answer:
        parts = getattr(rdata, "strings", None)
        if parts:
            records.append("".join(p.decode("utf-8", "replace") for p in parts))
        else:
            records.append(str(rdata).strip('"'))
    return records


async def _default_fetch(url: str) -> tuple[int, str]:
    import httpx

    async with httpx.AsyncClient(timeout=_FETCH_TIMEOUT, follow_redirects=False) as client:
        async with client.stream("GET", url, headers={"User-Agent": "NovaScan-Verify"}) as r:
            chunks: list[bytes] = []
            size = 0
            async for chunk in r.aiter_bytes():
                chunks.append(chunk)
                size += len(chunk)
                if size >= _MAX_BODY:
                    break
            return r.status_code, b"".join(chunks)[:_MAX_BODY].decode("utf-8", "replace")


# ------------------------------------------------------------------ verification
async def verify(
    host: str,
    token: str,
    method: str,
    *,
    fetch: FetchFn | None = None,
    resolve_txt: ResolveFn | None = None,
) -> VerificationResult:
    """Check that ``token`` is published for ``host`` via ``method`` ("dns" | "http").

    Never raises; every failure mode is reported in ``detail``.
    """
    method = (method or "").strip().lower()
    hostname = normalise_host(host)
    if method not in METHODS:
        return VerificationResult(False, method, f"unknown method {method!r}; use dns or http")
    if hostname is None:
        return VerificationResult(False, method, f"invalid host {host!r}")
    if not _token_valid(token or ""):
        return VerificationResult(False, method, "malformed token")
    try:
        if method == "dns":
            return await _verify_dns(hostname, token, resolve_txt or _default_resolve_txt)
        return await _verify_http(hostname, token, fetch or _default_fetch)
    except Exception as exc:  # noqa: BLE001 — verification must never crash the caller
        return VerificationResult(False, method, f"{type(exc).__name__}: {exc}")


async def _verify_dns(host: str, token: str, resolve_txt: ResolveFn) -> VerificationResult:
    name = dns_record_name(host)
    records = await resolve_txt(name)
    if _matches(token, records):
        return VerificationResult(True, "dns", f"TXT record found at {name}")
    apex_records = await resolve_txt(host)
    if _matches(token, apex_records):
        return VerificationResult(True, "dns", f"TXT record found at {host}")
    seen = len(records) + len(apex_records)
    if seen == 0:
        return VerificationResult(False, "dns", f"no TXT records at {name} or {host}")
    return VerificationResult(
        False, "dns", f"{seen} TXT record(s) found at {name} / {host}, none match the token"
    )


async def _verify_http(host: str, token: str, fetch: FetchFn) -> VerificationResult:
    from .egress import egress_refusal_resolved

    refusal = await egress_refusal_resolved(host)
    if refusal:
        return VerificationResult(False, "http", f"refusing to fetch from {host}: {refusal}")
    url = expected_http_url(host)
    status, body = await fetch(url)
    if status != 200:
        return VerificationResult(False, "http", f"GET {url} returned HTTP {status}")
    if _matches(token, [body]):
        return VerificationResult(True, "http", f"token found at {url}")
    return VerificationResult(False, "http", f"{url} served but does not contain the token")


__all__ = [
    "DNS_LABEL",
    "METHODS",
    "TOKEN_PREFIX",
    "WELL_KNOWN_PATH",
    "VerificationResult",
    "dns_record_name",
    "expected_dns_record",
    "expected_http_url",
    "issue_token",
    "normalise_host",
    "verify",
]
