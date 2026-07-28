"""Signed-license gate for on-premise (client-side) deployments.

The product ships as Docker images that run on hardware the *client* controls, so
no license check can be truly unbreakable — a determined operator can edit the
source or roll the clock back. What this package provides is a tamper-evident
*trial/subscription* lock: a license file the vendor signs with an Ed25519 private
key, carrying an ``expires_at`` timestamp. The running app verifies the signature
with an embedded public key and refuses to serve once the date passes. The client
cannot extend the date without the vendor's private key.

Two knobs mirror the existing auth design:
  * ``DAST_LICENSE_DISABLED=1``   — turn the gate off (local dev / tests).
  * ``DAST_LICENSE_PUBKEY=<hex>`` — override the embedded verifying key.

When no verifying key is configured at all (neither embedded nor env), the gate
"fails open" so a plain checkout runs unlocked. A real client build embeds a key
(see :data:`EMBEDDED_PUBKEY_HEX`) and ships a license file, which makes the gate
"fail closed": missing/expired/forged license => the API is blocked.
"""

from __future__ import annotations

from .gate import (
    LicenseStatus,
    check_license,
    licensing_active,
)

__all__ = ["LicenseStatus", "check_license", "licensing_active"]
