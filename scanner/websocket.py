"""WebSocket security probing — scanner-core capability for the "WebSocket security
testing" checklist item.

The dynamic crawler records the ``ws(s)://`` endpoints a page opens; this module
reasons about them. Two concerns:

* **Unencrypted transport** — a plain ``ws://`` endpoint carries messages (and often
  the session token used to authenticate the socket) in cleartext. Provable from the
  URL alone; no network needed. (CWE-319)
* **Missing Origin validation** — a server that completes the WebSocket handshake for
  a *foreign* ``Origin`` is open to Cross-Site WebSocket Hijacking: any web page can
  open an authenticated socket in the victim's browser. Confirming this needs a real
  handshake, done here with the optional ``websockets`` client and only against an
  authorized host. (CWE-346)

Like :mod:`scanner.tls_probe`, the pure classifier is unit-testable without a network
and the active probe degrades gracefully when the optional dependency is absent.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit


@dataclass(frozen=True)
class WsWeakness:
    kind: str  # "unencrypted" | "no-origin-validation"
    url: str
    detail: str


def ws_endpoint(url: str) -> str:
    """``ws(s)://host/path``: a socket's identity in a finding.

    The query is per connection on most stacks (Socket.IO's ``sid``, a one-time auth
    token), so a finding keyed on the whole URL was a new finding in every scan, and
    a fixed one in every diff (proof run, Juice Shop).
    """
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


def unencrypted_ws(urls: list[str]) -> list[WsWeakness]:
    """Flag plain ``ws://`` endpoints, one per endpoint. Pure — the URL scheme is the
    whole signal."""
    out: list[WsWeakness] = []
    seen: set[str] = set()
    for url in urls:
        endpoint = ws_endpoint(url)
        if urlsplit(url).scheme == "ws" and endpoint not in seen:
            seen.add(endpoint)
            out.append(
                WsWeakness(
                    "unencrypted", endpoint,
                    "WebSocket uses cleartext ws://; messages and any auth token sent "
                    "over it are exposed to network attackers. Use wss:// (TLS).",
                )
            )
    return out


async def probe_origin_validation(
    url: str, *, foreign_origin: str = "https://dast-cswsh-probe.invalid", timeout: float = 6.0
) -> bool | None:
    """Open ``url`` with a cross-site ``Origin`` header.

    Returns True if the server *accepted* the handshake (no Origin validation →
    Cross-Site WebSocket Hijacking risk), False if it rejected it, and None if the
    check could not run (``websockets`` not installed, connection error). Never raises.
    """
    try:
        import websockets  # lazy: optional dependency (ships with the browser extra)
    except ImportError:
        return None
    try:
        connect = websockets.connect(
            url, origin=foreign_origin, open_timeout=timeout, close_timeout=timeout
        )
        conn = await connect
    except Exception:  # noqa: BLE001 — rejection or transport error → not a confirmed accept
        return False
    try:
        await conn.close()
    except Exception:  # noqa: BLE001
        pass
    return True


__all__ = ["WsWeakness", "probe_origin_validation", "unencrypted_ws"]
