"""Raw-socket HTTP sender — byte-level request control, scanner-core capability.

Some checks need to put bytes on the wire that a well-behaved HTTP client will not
produce: conflicting ``Content-Length`` / ``Transfer-Encoding`` headers for request
smuggling, deliberately malformed framing, etc. ``httpx`` normalises those away, so
this module opens the socket itself.

Because it bypasses the HTTP engine, it re-implements the one guarantee that matters:
**scope enforcement**. :func:`send_raw` calls ``scope.guard`` before a socket opens,
so a raw request can no more escape scope than a normal one. Blocking socket work
runs in a worker thread.

It is intentionally minimal — send bytes, read whatever comes back within a read
timeout, and report *how long that took* and *whether the peer hung*. Timing is the
signal several protocol-desync checks rely on.
"""

from __future__ import annotations

import asyncio
import socket
import ssl
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class RawResponse:
    elapsed_ms: float
    data: bytes
    timed_out: bool  # the peer accepted the request but did not answer in time
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


async def send_raw(
    scope,  # type: ignore[no-untyped-def]  # ScopeManager
    host: str,
    port: int,
    *,
    use_tls: bool,
    raw_request: bytes,
    connect_timeout: float = 8.0,
    read_timeout: float = 8.0,
) -> RawResponse:
    """Send ``raw_request`` verbatim to ``host:port`` and time the response.

    ``scope.guard`` runs first (raising ``ScopeError`` if the host is out of scope /
    unauthorised — that propagates). ``timed_out`` means the peer took the request but
    produced no response before ``read_timeout`` — the tell-tale of a protocol desync.
    """
    scheme = "https" if use_tls else "http"
    scope.guard(f"{scheme}://{host}:{port}/")  # safety invariant
    return await asyncio.to_thread(
        _send_sync, host, port, use_tls, raw_request, connect_timeout, read_timeout
    )


def _send_sync(
    host: str, port: int, use_tls: bool, raw: bytes, connect_timeout: float, read_timeout: float
) -> RawResponse:
    start = time.monotonic()
    try:
        sock: socket.socket = socket.create_connection((host, port), timeout=connect_timeout)
    except Exception as exc:  # noqa: BLE001 — connect failures are data
        return RawResponse((time.monotonic() - start) * 1000, b"", False, error=str(exc))

    try:
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        sock.sendall(raw)
        sock.settimeout(read_timeout)
        data = b""
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
                # Enough to see the response status/headers — don't wait for the body.
                if b"\r\n\r\n" in data:
                    break
        except TimeoutError:
            return RawResponse((time.monotonic() - start) * 1000, data, timed_out=True)
        return RawResponse((time.monotonic() - start) * 1000, data, timed_out=False)
    except Exception as exc:  # noqa: BLE001 — any I/O error is data, not a crash
        return RawResponse((time.monotonic() - start) * 1000, b"", False, error=str(exc))
    finally:
        try:
            sock.close()
        except Exception:  # noqa: BLE001
            pass


__all__ = ["RawResponse", "send_raw"]
