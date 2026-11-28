"""Open-redirect payloads pointing at a sentinel host we control the name of."""

from __future__ import annotations

# A host that could only appear in a Location header if the app reflected our
# attacker-controlled value into the redirect target.
MARKER_HOST = "dast-open-redirect.example.net"

REDIRECT_PAYLOADS: tuple[str, ...] = (
    f"https://{MARKER_HOST}/",
    f"//{MARKER_HOST}/",
    f"https:/{MARKER_HOST}",
)


def allowlist_bypass_payloads(observed: str) -> tuple[str, ...]:
    """Payloads that carry an allowed destination yet send the browser to our host.

    Built from the parameter's own observed value when it is an absolute URL — the
    destination the app already accepts. A check that the target *contains* that URL
    (``url.includes(allowed)``, as OWASP Juice Shop's ``/redirect?to=`` does), or that
    it *starts with* the allowed host, is passed by putting the allowed URL in our
    query or fragment, or the allowed host in our userinfo. Recall suite, 2026-11-28:
    the plain payloads were refused by that allow-list and the redirect was missed."""
    from urllib.parse import urlsplit

    parts = urlsplit(observed or "")
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return ()
    return (
        f"https://{MARKER_HOST}/?{observed}",
        f"https://{MARKER_HOST}/#{observed}",
        f"https://{parts.hostname}@{MARKER_HOST}/",
    )
