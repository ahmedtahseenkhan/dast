"""Benign file-upload probes.

We deliberately do NOT upload executable web shells. Planting live code on a target
— even an authorized one — is reckless and can outlast the test. Instead we upload
harmless files whose *type should be rejected* by a correctly configured uploader
(HTML/SVG/PHP-as-text). If the server accepts one and serves it back verbatim, that
proves an unrestricted upload without leaving anything dangerous behind. Each file
carries a unique marker so we can positively identify our own upload on retrieval.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class UploadProbe:
    """One candidate upload. ``ext`` is appended to a marker to form the filename."""

    ext: str
    content_type: str
    body_template: str  # ``{marker}`` is substituted with the run's unique token


# Ordered most-to-least likely to reveal a misconfiguration. All inert.
UPLOAD_PROBES: tuple[UploadProbe, ...] = (
    # PHP source uploaded as plain text — if accepted and served, the extension
    # filter is absent; the body is an echo, harmless as static text.
    UploadProbe(".php", "text/plain", "<?php /* {marker} */ echo '{marker}'; ?>"),
    # HTML — accepted + served under the app origin means stored-XSS-grade upload.
    UploadProbe(".html", "text/html", "<!-- {marker} --><h1>{marker}</h1>"),
    # SVG can carry script; a permissive image uploader often lets it through.
    UploadProbe(
        ".svg",
        "image/svg+xml",
        '<svg xmlns="http://www.w3.org/2000/svg"><!-- {marker} --><title>{marker}</title></svg>',
    ),
)


def marker_token(seed: str) -> str:
    """A filesystem- and URL-safe marker unlikely to occur naturally."""
    return f"dastup{seed}"
