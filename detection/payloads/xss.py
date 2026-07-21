"""Reflected-XSS payloads.

Each payload embeds a unique token so we can (a) locate the reflection and (b) tell
our own injection apart from pre-existing page content. The tag-breaking shape is
what distinguishes *executable* reflection from a safely-encoded echo: if the raw
``<svg .../>`` / ``<img ...>`` survives into the response verbatim, the app failed
to encode output in an HTML context.
"""

from __future__ import annotations


def breaking_payload(token: str) -> str:
    """HTML-context breakout carrying a unique token."""
    return f'"><svg onload=alert(1)>{token}'


def img_payload(token: str) -> str:
    """A second, structurally-different payload used for the verification pass."""
    return f"<img src=x onerror=alert(1)>{token}"


def is_unencoded_reflection(payload: str, token: str, body: str) -> bool:
    """True only if the exact tag-breaking payload survived into the body verbatim.

    Requiring the whole payload substring (not just the token) means a response that
    HTML-encodes ``<``/``>`` (``&lt;svg...``) is correctly NOT flagged — that app is
    doing the right thing.
    """
    return token in body and payload in body
