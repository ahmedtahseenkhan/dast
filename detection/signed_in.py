"""Whether a response shows what a signed-in session sees, decided by comparison.

The old test was "no password field on the page, so we are signed in". That is true of
an SPA shell (its sign-in form is drawn by JavaScript after load), of a JSON
``401 {"error": "unauthorized"}``, of a rate limiter's 429 and of a CDN error page,
so a check built on it reported "logout does not invalidate the session" whenever the
signed-out answer was any of those.

The test here is a differential. A response is the signed-in view when it matches what
the session saw while signed in *and* differs from what an anonymous visitor gets.
When the two views cannot be told apart (the SPA shell both get, or a page with no
per-user content), the answer is "can't tell", never "signed in".
"""

from __future__ import annotations

import re
from difflib import SequenceMatcher

from scanner.transport import HttpTransaction

from .responder import is_application

#: Long opaque runs — CSRF tokens, nonces, session ids, asset hashes — differ on every
#: render and say nothing about which view this is.
_VOLATILE = re.compile(r"[A-Za-z0-9_\-+/=]{16,}")
_PASSWORD_FIELD = re.compile(r"""<input[^>]*type\s*=\s*['"]?password""", re.IGNORECASE)
_MAX = 20000
#: At or above: the same view. Two views closer than this cannot be told apart.
_SAME = 0.95
#: How much closer to the signed-in view than to the anonymous one a response must be.
_MARGIN = 0.05


def _comparable(text: str) -> str:
    return re.sub(r"\s+", " ", _VOLATILE.sub("~", (text or "")[:_MAX])).strip()


def similarity(a: HttpTransaction, b: HttpTransaction) -> float:
    """0..1 similarity of two bodies, ignoring whitespace and volatile tokens. A
    different status is a different view."""
    if a.status_code != b.status_code:
        return 0.0
    return SequenceMatcher(None, _comparable(a.text), _comparable(b.text),
                           autojunk=False).ratio()


def shows_login_form(tx: HttpTransaction) -> bool:
    return _PASSWORD_FIELD.search(tx.text or "") is not None


def _signed_out_answer(tx: HttpTransaction) -> bool:
    """A status that means "not signed in" whatever the body says."""
    return tx.status_code in (401, 403) or 300 <= tx.status_code < 400


def views_differ(
    signed_in: HttpTransaction, anonymous: HttpTransaction | None, marker: str = ""
) -> bool:
    """Whether a signed-in and an anonymous fetch of the same page can be told apart.
    Without this, nothing about a later response says which of the two it is."""
    if not is_application(signed_in) or not 200 <= signed_in.status_code < 300:
        return False
    if shows_login_form(signed_in):
        return False
    if marker:
        return marker in (signed_in.text or "") and (
            anonymous is None or marker not in (anonymous.text or "")
        )
    if anonymous is None or not is_application(anonymous):
        return False
    if _signed_out_answer(anonymous) or shows_login_form(anonymous):
        return True
    return similarity(signed_in, anonymous) < _SAME


def signed_in_view(
    candidate: HttpTransaction,
    *,
    signed_in: HttpTransaction,
    anonymous: HttpTransaction | None,
    marker: str = "",
) -> bool | None:
    """True when ``candidate`` is the signed-in view, False when it is the signed-out
    one, None when it can't be told: the views don't differ, or something other than
    the application answered (a 429, a CDN error page, a WAF block).

    ``marker`` is text only a signed-in page carries (a scan's ``success_contains``);
    it is trusted only if the anonymous page lacks it.
    """
    if not is_application(candidate):
        return None
    if _signed_out_answer(candidate) or shows_login_form(candidate):
        return False
    if not 200 <= candidate.status_code < 300:
        return None
    if not views_differ(signed_in, anonymous, marker):
        return None
    if marker:
        return marker in (candidate.text or "")
    to_signed_in = similarity(candidate, signed_in)
    if anonymous is None or _signed_out_answer(anonymous) or shows_login_form(anonymous):
        return True if to_signed_in >= _SAME else None
    to_anonymous = similarity(candidate, anonymous)
    if to_signed_in >= _SAME and to_signed_in - to_anonymous >= _MARGIN:
        return True
    if to_anonymous >= to_signed_in:
        return False
    return None
