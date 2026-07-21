"""Versioned payload library.

Small and deliberate for Phase 3. The point of a DAST moat is not payload *count*
but payload *discrimination* — each payload here is paired with a specific
detection signal and a verification step in its check, so a reflection or error is
only ever reported when the evidence is unambiguous.
"""

from __future__ import annotations

PAYLOADS_VERSION = "2026.03"
