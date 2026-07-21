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
