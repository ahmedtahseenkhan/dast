"""URLs that end the session they are requested with.

Requesting a sign-out URL — following its link, submitting its form, or sending it as
the baseline of an injection test — destroys the scan's signed-in session, and the
rest of the scan then tests the application signed out. The crawler never navigated
to one, but a sign-out *form* still became an attack input: on shaheenom.com (Laravel)
the layout's ``<form method="POST" action="/logout">`` with its hidden ``_token`` went
into the active pass with the page's real token as the value, so the first baseline
probe was a valid sign-out. This one predicate serves the crawler's navigation gate,
its form and link inputs, and the active pass, so no route around it is left.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

#: Case-insensitive substrings of a URL that mark it as a sign-out, covering the
#: separators frameworks use (Rails/Devise ``/users/sign_out``, ``?action=logout``).
SESSION_ENDING_PATTERNS: tuple[str, ...] = (
    "logout",
    "log-out",
    "log_out",
    "signout",
    "sign-out",
    "sign_out",
    "logoff",
    "log-off",
    "log_off",
)


def ends_session(url: str, patterns: tuple[str, ...] = SESSION_ENDING_PATTERNS) -> bool:
    """Whether requesting ``url`` would sign the scan out."""
    low = url.lower()
    return any(p in low for p in patterns)


#: The resource a sign-out deletes: Rails 8's authentication generator signs out with
#: ``DELETE /session`` (a ``button_to`` form sending ``_method=delete``), others use
#: ``/sessions``, ``/login`` or ``/auth/session``. No sign-out word is in the URL.
_SESSION_RESOURCE = re.compile(
    r"/(?:user_|auth/)?sessions?/?$|/(?:log|sign)[-_]?in/?$|/auth/?$", re.IGNORECASE)


def input_ends_session(inp: Any) -> bool:
    """Whether testing ``inp`` would sign the scan out: its URL is a sign-out, or it
    deletes the session resource — by method, or by the ``_method=delete`` override a
    form sends. Rails 8's sign-out button was probed as an ordinary form, with the
    page's real authenticity token, and signed a clean Rails app's scan out four times
    (precision suite, 2026-11-22)."""
    if ends_session(inp.url):
        return True
    fields = {inp.name: inp.example_value, **(inp.siblings or {})}
    override = next((str(v) for k, v in fields.items() if k.lower() == "_method"), "")
    deletes = inp.method.upper() == "DELETE" or override.strip().lower() == "delete"
    return deletes and _SESSION_RESOURCE.search(urlsplit(inp.url).path or "/") is not None


__all__ = ["SESSION_ENDING_PATTERNS", "ends_session", "input_ends_session"]
