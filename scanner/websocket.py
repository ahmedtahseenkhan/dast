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


def http_twin(url: str) -> str:
    """The http(s) URL a WebSocket's handshake is judged as: ``ws`` is ``http`` and
    ``wss`` is ``https``, with host, port, path and query unchanged. Scope rules are
    written for http(s), so a socket is in scope exactly when its handshake is."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    scheme = {"ws": "http", "wss": "https"}.get(parts.scheme.lower(), parts.scheme.lower())
    return urlunsplit((scheme, parts.netloc, parts.path, parts.query, ""))


def ws_endpoint(url: str) -> str:
    """``ws(s)://host/path``: a socket's identity in a finding.

    The query is per connection on most stacks (Socket.IO's ``sid``, a one-time auth
    token), so a finding keyed on the whole URL was a new finding in every scan, and
    a fixed one in every diff (proof run, Juice Shop).
    """
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


#: Live-reload sockets that development servers open in every page they serve. They
#: carry file-change notices, never user data, and production builds do not serve
#: them. Next.js's ``/_next/webpack-hmr`` was reported as cross-site WebSocket
#: hijacking (High) and cleartext transport (Medium) on a local Next.js app.
_DEV_SOCKETS: tuple[tuple[str, str], ...] = (
    ("/_next/webpack-hmr", "Next.js development server"),
    ("/_next/turbopack-hmr", "Next.js development server (Turbopack)"),
    ("/sockjs-node", "webpack-dev-server"),
    ("/ng-cli-ws", "Angular CLI development server"),
    ("/livereload", "LiveReload"),
    ("/browser-sync/socket.io", "BrowserSync"),
)


def dev_server_socket(url: str) -> str | None:
    """The development server that serves ``url``'s live-reload socket, or None when it
    is an application socket."""
    path = (urlsplit(url).path or "/").rstrip("/").lower()
    for prefix, server in _DEV_SOCKETS:
        if path == prefix or path.startswith(prefix + "/"):
            return server
    return None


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
    url: str, *, foreign_origin: str = "https://dast-cswsh-probe.invalid", timeout: float = 6.0,
    connect_to: str | None = None,
) -> bool | None:
    """Open ``url`` with a cross-site ``Origin`` header.

    Returns True if the server *accepted* the handshake (no Origin validation →
    Cross-Site WebSocket Hijacking risk), False if it rejected it, and None if the
    check could not run (``websockets`` not installed, connection error). Never raises.

    ``connect_to``: the address the caller's scope gate resolved and pinned for the
    host. The socket goes there, not to a second lookup that could return another
    (blocked) address; TLS still verifies the URL's host name. Callers gate first:
    this function opens whatever it is given.
    """
    try:
        import websockets  # lazy: optional dependency (ships with the browser extra)
    except ImportError:
        return None
    pinned = {"host": connect_to} if connect_to else {}
    try:
        connect = websockets.connect(
            url, origin=foreign_origin, open_timeout=timeout, close_timeout=timeout,
            **pinned,
        )
        conn = await connect
    except Exception:  # noqa: BLE001 — rejection or transport error → not a confirmed accept
        return False
    try:
        await conn.close()
    except Exception:  # noqa: BLE001
        pass
    return True


__all__ = ["WsWeakness", "http_twin", "probe_origin_validation", "unencrypted_ws"]
