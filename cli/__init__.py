"""Command-line scanner — the headless, CI-friendly entry point.

Runs a full scan in-process (no server needed): it is the "local scanner agent"
from the architecture. Honors the same safety gates as the API — scope and an
explicit authorization attestation are required before any request is sent.
"""

from __future__ import annotations

from .main import main

__all__ = ["main"]
