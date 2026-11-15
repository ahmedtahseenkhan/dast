"""Which cookie carries the session: one rule for every check that asks.

The session-fixation and logout probes picked "session" cookies by substring —
``sess``, ``sid``, ``auth`` or ``token`` anywhere in the name — so a CSRF cookie
(``XSRF-TOKEN``), next-auth's ``csrf-token`` and ``callback-url``, an analytics id
(``_hjSessionUser_…``) or a load balancer's stickiness cookie counted as the session.
A pre-login CSRF cookie that legitimately survives login was then reported as session
fixation (checks-auth-session.md). The cookie-hygiene checks went the other way: an
exact list that never knew Rails' ``_app_session`` or next-auth's session token.

The rule here: a framework's own session cookie name matches exactly (or by its
documented prefix); any other name must contain a session word as a whole word —
split on punctuation and camelCase, so ``sessionToken`` and ``_shop_session`` match
and ``possession`` does not — and none of the words that mark another purpose.
"""

from __future__ import annotations

import re

#: Framework and platform session cookies, by exact (case-insensitive) name.
_FRAMEWORK = frozenset({
    "jsessionid", "phpsessid", "asp.net_sessionid", ".aspnetcore.session",
    ".aspnetcore.cookies", ".aspxauth", "connect.sid", "express.sid", "koa.sess",
    "rack.session", "laravel_session", "ci_session", "_session_id", "play_session",
    "cfid", "cftoken", "next-auth.session-token", "__secure-next-auth.session-token",
    "authjs.session-token", "__secure-authjs.session-token",
})
#: Names a platform builds from a prefix plus a site-specific suffix.
_PREFIXES = ("aspsessionid", "wordpress_logged_in_", "wordpress_sec_")
#: Drupal's ``SESS``/``SSESS`` prefix is followed by a hash, nothing else.
_DRUPAL = re.compile(r"^s?sess[0-9a-f]{16,}$")

#: Whole words that name a session or its credential.
_SESSION_WORDS = frozenset({
    "session", "sess", "sid", "sessid", "sessionid", "sessiontoken", "sessionkey",
    "auth", "authtoken", "token", "accesstoken", "jwt",
})
#: Whole words that mark a cookie as something else, even beside a session word.
_OTHER_PURPOSE = frozenset({
    # Anti-forgery and OAuth/OIDC flow state
    "csrf", "xsrf", "csrftoken", "xsrftoken", "callback", "url", "redirect", "return",
    "state", "nonce", "pkce", "verifier",
    # CDN, bot management and load-balancer stickiness
    "cf", "bm", "clearance", "cfruid", "cfuvid", "incap", "visid", "awsalb", "awsalbcors",
    "awselb", "ak", "bmsc",
    # Analytics, consent and preferences
    "ga", "gid", "hj", "ajs", "amplitude", "mp", "intercom", "hubspot", "hs", "dd",
    "rum", "consent", "theme", "lang", "locale", "device", "push",
})

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SEPARATORS = re.compile(r"[^a-z0-9]+")


def _words(name: str) -> set[str]:
    return {w for w in _SEPARATORS.split(_CAMEL.sub("_", name).lower()) if w}


def is_session_cookie(name: str | None) -> bool:
    """True when a cookie of this name carries the session (or its credential)."""
    if not name:
        return False
    lowered = name.strip().lower()
    if lowered in _FRAMEWORK or _DRUPAL.match(lowered):
        return True
    if lowered.startswith(_PREFIXES):
        return True
    words = _words(name.strip())
    return bool(words & _SESSION_WORDS) and not words & _OTHER_PURPOSE
