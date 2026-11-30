"""Public library CDNs the scan's browser may load scripts, styles and fonts from.

The browser refuses every request outside the scan's scope, which kept a page from
ever making the scanner touch someone else's server — and also kept most pages from
working. A login form whose submit handler is jQuery, loaded from Google's library
CDN, never ran in the crawl: ``$`` was undefined, the form was never sent, and the
endpoint it posts to (where another vendor found a blind SQL injection) was never
tested (client engagement, 2026-11-29). Browser-driven scanners load a page's
third-party libraries for this reason; only attack traffic is held to scope.

So a page may fetch from the hosts below, and nothing else from them:

* exact hostnames, not patterns, all public library mirrors;
* ``GET`` over ``https`` on port 443, for a script, stylesheet or font only — the
  page's own ``fetch``/XHR to the same host, a WebSocket, a form post, a navigation
  are still refused;
* without the target's credentials: cookies, ``Authorization`` and the headers the
  scan adds are stripped (:func:`library_headers`);
* never a payload: the active pass sends through the HTTP engine, which has no such
  exception.

Each scan records which of these hosts it used, for its report and the audit log. An
admin can switch it off (setting ``browser_library_cdns``, or
``DAST_BROWSER_LIBRARY_CDNS=0``); then the browser is held to scope alone, as before.
"""

from __future__ import annotations

import os
from contextvars import ContextVar
from urllib.parse import urlsplit

#: Public mirrors of open-source front-end libraries and web fonts. A host here
#: serves the same files to every site; none is an application.
LIBRARY_CDN_HOSTS = frozenset({
    "ajax.googleapis.com",      # Google Hosted Libraries (jQuery, …)
    "fonts.googleapis.com",     # Google Fonts stylesheets
    "fonts.gstatic.com",        # Google Fonts files
    "cdn.jsdelivr.net",
    "cdnjs.cloudflare.com",
    "unpkg.com",
    "code.jquery.com",
    "stackpath.bootstrapcdn.com",
    "maxcdn.bootstrapcdn.com",
    "ajax.aspnetcdn.com",       # Microsoft Ajax CDN
})
#: Playwright and CDP name these the same, modulo case.
_RESOURCE_TYPES = frozenset({"script", "stylesheet", "font"})
#: Headers a library request keeps. Everything else — cookies, Authorization, an API
#: key the scan injects into every browser request — stays with the target.
_KEPT_HEADERS = frozenset({
    "accept", "accept-encoding", "accept-language", "user-agent", "origin",
    "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site",
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
})

ENV = "DAST_BROWSER_LIBRARY_CDNS"
_ENABLED: ContextVar[bool | None] = ContextVar("dast_browser_library_cdns", default=None)


def set_enabled(value: bool | None) -> None:
    """The setting for browsers launched from this context on (a scan sets it from
    the admin setting); None falls back to the environment."""
    _ENABLED.set(value)


def enabled() -> bool:
    value = _ENABLED.get()
    if value is not None:
        return value
    raw = os.environ.get(ENV, "").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def library_host(host: str, port: int) -> bool:
    """Whether the browser may open a connection to ``host:port`` as a library CDN."""
    return enabled() and port == 443 and host.lower().rstrip(".") in LIBRARY_CDN_HOSTS


def library_request(url: str, method: str, resource_type: str) -> bool:
    """Whether this browser request is a library download the browser may make."""
    if not enabled():
        return False
    try:
        parts = urlsplit(url)
        port = parts.port or 443
    except ValueError:
        return False
    return (
        parts.scheme == "https"
        and port == 443
        and (parts.hostname or "") in LIBRARY_CDN_HOSTS
        and (method or "GET").upper() == "GET"
        and (resource_type or "").lower() in _RESOURCE_TYPES
    )


def library_headers(headers: dict[str, str] | None) -> dict[str, str]:
    """The request's headers without anything that identifies the scan's session."""
    return {k: v for k, v in (headers or {}).items() if k.lower() in _KEPT_HEADERS}
