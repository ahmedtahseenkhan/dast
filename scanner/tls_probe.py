"""TLS configuration probe — scanner-core capability, scope-guarded.

Detection checks are network-free, so the actual TLS handshakes live here in the
scanner core (like the HTTP engine). :func:`probe_tls` opens raw sockets, so — per
the safety invariant — it routes through the scope manager's ``guard`` before
connecting: a TLS probe cannot touch a host the scope does not allow.

It reports two crypto-transit weaknesses:

  * **Deprecated protocol versions** (SSLv3 / TLS 1.0 / TLS 1.1) that still complete a
    handshake, enumerated by forcing each version.
  * A **weak cipher** negotiated on a default handshake (RC4, 3DES, DES, NULL,
    EXPORT, MD5, anonymous).

The pure :func:`weaknesses` classifier turns a :class:`TlsInfo` into weakness records
and is what the detection layer reasons about; it is fully unit-testable without a
network. Note: on a hardened local OpenSSL the client may be unable to *offer* a
deprecated version, so enumeration can under-report — a false negative, never a false
positive.
"""

from __future__ import annotations

import asyncio
import re
import socket
import ssl
import warnings
from dataclasses import dataclass

# Deprecated (name → ssl.TLSVersion), guarded for builds that dropped SSLv3.
_DEPRECATED: dict[str, ssl.TLSVersion] = {}
for _display, _attr in (("SSLv3", "SSLv3"), ("TLSv1", "TLSv1"), ("TLSv1.1", "TLSv1_1")):
    _v = getattr(ssl.TLSVersion, _attr, None)
    if _v is not None:
        _DEPRECATED[_display] = _v

_WEAK_CIPHER = re.compile(
    r"\bRC4|3DES|DES-|_DES_|\bNULL|EXPORT|\bMD5\b|ANON|ADH|AECDH", re.IGNORECASE
)


@dataclass(frozen=True)
class TlsInfo:
    host: str
    port: int
    reachable: bool
    weak_protocols: tuple[str, ...] = ()
    negotiated_protocol: str | None = None
    negotiated_cipher: str | None = None


@dataclass(frozen=True)
class TlsWeakness:
    kind: str  # "weak-protocol" | "weak-cipher"
    severity: str  # "high" | "medium"
    detail: str


def weaknesses(info: TlsInfo) -> list[TlsWeakness]:
    """Pure classifier: TlsInfo → weakness records. No I/O."""
    out: list[TlsWeakness] = []
    if info.weak_protocols:
        # SSLv3 is broken outright (POODLE). TLS 1.0/1.1 are deprecated (RFC 8996) and
        # fail PCI DSS, but exploiting them needs a downgraded, CBC-mode session — the
        # rating Tenable, Qualys and ASV scans give them is Medium, not High. A High
        # here made every Cloudflare-default site read "High risk" on this alone.
        out.append(
            TlsWeakness(
                "weak-protocol",
                "high" if "SSLv3" in info.weak_protocols else "medium",
                "server accepts deprecated protocol(s): " + ", ".join(info.weak_protocols),
            )
        )
    if info.negotiated_cipher and _WEAK_CIPHER.search(info.negotiated_cipher):
        out.append(
            TlsWeakness(
                "weak-cipher",
                "medium",
                f"weak cipher negotiated: {info.negotiated_cipher}",
            )
        )
    return out


async def probe_tls(scope, host: str, port: int = 443, *, timeout: float = 8.0) -> TlsInfo | None:  # type: ignore[no-untyped-def]
    """Handshake with ``host:port`` and report its TLS posture.

    ``scope`` is the :class:`ScopeManager`; ``guard`` enforces that the host is in
    scope before any socket opens (raising ``ScopeError`` if not — which propagates,
    never swallowed). Blocking socket work runs in a worker thread.
    """
    scope.guard(f"https://{host}:{port}/")  # safety invariant — raises if out of scope
    return await asyncio.to_thread(_probe_sync, host, port, timeout)


def _probe_sync(host: str, port: int, timeout: float) -> TlsInfo:
    reachable = False
    negotiated_protocol: str | None = None
    negotiated_cipher: str | None = None

    # A modern handshake: reachability + the default-negotiated protocol/cipher.
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # trust is _tls_finding's job; we read config
        with socket.create_connection((host, port), timeout=timeout) as sock, \
                ctx.wrap_socket(sock, server_hostname=host) as tls:
            reachable = True
            negotiated_protocol = tls.version()
            cipher = tls.cipher()
            negotiated_cipher = cipher[0] if cipher else None
    except Exception:  # noqa: BLE001 — any connect/handshake failure is data, not a crash
        pass

    weak: list[str] = []
    for name, version in _DEPRECATED.items():
        if _handshake_with_version(host, port, version, timeout):
            weak.append(name)
            reachable = True

    return TlsInfo(
        host=host,
        port=port,
        reachable=reachable,
        weak_protocols=tuple(weak),
        negotiated_protocol=negotiated_protocol,
        negotiated_cipher=negotiated_cipher,
    )


def _handshake_with_version(host: str, port: int, version: ssl.TLSVersion, timeout: float) -> bool:
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():
            # We deliberately pin deprecated versions to test for their support;
            # ssl warns on assignment — that's expected, not something to surface.
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = version
            ctx.maximum_version = version
        try:
            ctx.set_ciphers("DEFAULT@SECLEVEL=0")  # allow legacy ciphers to be offered
        except ssl.SSLError:
            pass
        with socket.create_connection((host, port), timeout=timeout) as sock, \
                ctx.wrap_socket(sock, server_hostname=host):
            return True
    except Exception:  # noqa: BLE001 — failure means the version isn't (mutually) usable
        return False


__all__ = ["TlsInfo", "TlsWeakness", "probe_tls", "weaknesses"]
