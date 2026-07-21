"""HTTP request smuggling (CL.TE / TE.CL) detection via safe timing probes.

Front-end and back-end servers can disagree on where one request ends when a message
carries both ``Content-Length`` and ``Transfer-Encoding`` headers. That desync lets an
attacker prepend bytes to *other users'* requests — one of the highest-impact web
bugs. (CWE-444.)

Detection uses the standard **timing** technique (PortSwigger): craft a message that,
*if* the back-end interprets the framing the vulnerable way, leaves it waiting for
bytes that never arrive — so the connection hangs. A baseline request answers fast; a
probe that hangs (or is dramatically slower) indicates a desync.

This is intentionally the *safe* form — the probes cause a self-inflicted hang, never
a poisoned request aimed at another user. Even so it is **destructive/opt-in**: an
abnormal request can disturb fragile intermediaries, so it only runs under an explicit
opt-in and is audit-logged upstream.
"""

from __future__ import annotations

from .raw_http import RawResponse, send_raw

# A probe that hangs this far past the baseline is treated as a desync signal.
_DELAY_THRESHOLD_MS = 5000.0


def _clte_probe(host: str, path: str) -> bytes:
    """CL.TE timing probe: front-end honours Content-Length, back-end honours
    Transfer-Encoding and hangs waiting for the next chunk."""
    body = "1\r\nA\r\nX"  # front-end (CL=4) forwards only '1\r\nA'; back-end (TE) then hangs
    return (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"Content-Length: 4\r\n"
        f"Connection: close\r\n"
        f"\r\n"
        f"{body}"
    ).encode()


def _tecl_probe(host: str, path: str) -> bytes:
    """TE.CL timing probe: front-end honours Transfer-Encoding, back-end honours
    Content-Length and hangs waiting for bytes the front-end already consumed."""
    body = "0\r\n\r\nX"  # front-end (TE) ends at '0'; back-end (CL=6) waits for more
    return (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"Content-Length: 6\r\n"
        f"Connection: close\r\n"
        f"\r\n"
        f"{body}"
    ).encode()


def _baseline(host: str, path: str) -> bytes:
    return (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
    ).encode()


def smuggling_verdicts(
    baseline_ms: float,
    probes: list[tuple[str, float, bool]],
    delay_threshold_ms: float = _DELAY_THRESHOLD_MS,
) -> list[tuple[str, str]]:
    """Pure classifier. ``probes`` is ``(technique, elapsed_ms, timed_out)`` per probe.

    A probe that hung (while the baseline answered), or that took at least
    ``delay_threshold_ms`` longer than the baseline, is reported as a desync signal.
    Returns ``(technique, reason)`` pairs.
    """
    out: list[tuple[str, str]] = []
    for technique, elapsed_ms, timed_out in probes:
        if timed_out and elapsed_ms > baseline_ms:
            out.append(
                (technique, "the connection hung after the probe (baseline answered promptly)")
            )
        elif elapsed_ms - baseline_ms >= delay_threshold_ms:
            delta = int(elapsed_ms - baseline_ms)
            out.append((technique, f"the probe was {delta} ms slower than the baseline"))
    return out


async def probe_smuggling(
    scope,  # type: ignore[no-untyped-def]  # ScopeManager
    host: str,
    port: int,
    *,
    use_tls: bool,
    path: str = "/",
    read_timeout: float = 8.0,
) -> list[tuple[str, str]]:
    """Send a baseline + CL.TE + TE.CL probe and classify the timings.

    All three go through the scope-guarded raw sender. Returns ``(technique, reason)``
    for each desync signal (empty if none). If the baseline itself hangs or errors, we
    cannot establish a reference and return nothing (inconclusive, never a false
    positive).
    """
    async def send(raw: bytes) -> RawResponse:
        return await send_raw(
            scope, host, port, use_tls=use_tls, raw_request=raw, read_timeout=read_timeout
        )

    baseline = await send(_baseline(host, path))  # ScopeError (if any) propagates
    if baseline.timed_out or not baseline.ok:
        return []
    results: list[tuple[str, float, bool]] = []
    for technique, builder in (("CL.TE", _clte_probe), ("TE.CL", _tecl_probe)):
        resp = await send(builder(host, path))
        if not resp.ok:
            continue
        results.append((technique, resp.elapsed_ms, resp.timed_out))
    return smuggling_verdicts(baseline.elapsed_ms, results)


__all__ = ["probe_smuggling", "smuggling_verdicts"]
