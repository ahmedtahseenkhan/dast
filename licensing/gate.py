"""Verify a signed license file and report its status.

License file format (a single line, ASCII)::

    <payload_b64url>.<signature_b64url>

``payload`` is the raw UTF-8 JSON bytes that were signed; ``signature`` is the
Ed25519 signature over exactly those bytes. Verifying re-decodes ``payload`` and
checks the signature against the verifying key before trusting any field, so an
attacker cannot alter ``expires_at`` without invalidating the signature.

Payload schema::

    {"client": "Acme Corp", "issued_at": 1719446400, "expires_at": 1719878400,
     "features": ["scan", "report"], "note": "5-day evaluation"}
"""

from __future__ import annotations

import base64
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# ---------------------------------------------------------------------------
# Embedded verifying (public) key.
#
# Leave EMPTY in the source repo. For a client build, run
#     python -m licensing.issuer keygen
# and paste the printed public-key hex here (or set DAST_LICENSE_PUBKEY at
# deploy time). The matching PRIVATE key never leaves the vendor's machine.
# ---------------------------------------------------------------------------
EMBEDDED_PUBKEY_HEX = ""

# Warn (don't block) when the license has this many days or fewer remaining.
DEFAULT_GRACE_WARNING_DAYS = 5


@dataclass(frozen=True)
class LicenseStatus:
    """Outcome of a license check. ``ok`` is the only thing the gate blocks on."""

    ok: bool
    reason: str = ""
    client: str = ""
    expires_at: int | None = None
    issued_at: int | None = None
    days_remaining: float | None = None
    features: tuple[str, ...] = field(default_factory=tuple)
    # True only when licensing is enforced (a verifying key is configured).
    enforced: bool = True

    @property
    def expiring_soon(self) -> bool:
        return (
            self.ok
            and self.enforced
            and self.days_remaining is not None
            and self.days_remaining <= DEFAULT_GRACE_WARNING_DAYS
        )

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "reason": self.reason,
            "client": self.client,
            "expires_at": self.expires_at,
            "issued_at": self.issued_at,
            "days_remaining": (
                round(self.days_remaining, 2) if self.days_remaining is not None else None
            ),
            "features": list(self.features),
            "enforced": self.enforced,
            "expiring_soon": self.expiring_soon,
        }


def _verifying_key_hex() -> str:
    return (os.environ.get("DAST_LICENSE_PUBKEY") or EMBEDDED_PUBKEY_HEX or "").strip()


def licensing_active() -> bool:
    """True when the gate should enforce (a verifying key is configured and the
    disable switch is not set)."""
    if os.environ.get("DAST_LICENSE_DISABLED") == "1":
        return False
    return bool(_verifying_key_hex())


def _data_dir() -> Path:
    explicit = os.environ.get("DAST_DATA_DIR")
    if explicit:
        return Path(explicit)
    audit = os.environ.get("DAST_AUDIT_LOG")
    return Path(audit).parent if audit else Path(".")


def _license_path() -> Path:
    explicit = os.environ.get("DAST_LICENSE_FILE")
    return Path(explicit) if explicit else _data_dir() / "license.key"


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _now() -> float:
    return time.time()


def check_license(path: str | os.PathLike | None = None) -> LicenseStatus:
    """Load, verify, and evaluate the license. Never raises — every failure mode
    resolves to a ``LicenseStatus`` the gate can act on."""
    if not licensing_active():
        return LicenseStatus(ok=True, reason="licensing disabled", enforced=False)

    key_hex = _verifying_key_hex()
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex))
    except ValueError:
        # A misconfigured build must not silently unlock — treat as blocked.
        return LicenseStatus(ok=False, reason="invalid verifying key configured")

    lic_path = Path(path) if path is not None else _license_path()
    try:
        raw = lic_path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return LicenseStatus(ok=False, reason=f"no license file at {lic_path}")

    if raw.count(".") != 1:
        return LicenseStatus(ok=False, reason="malformed license (expected payload.signature)")
    payload_b64, sig_b64 = raw.split(".")
    try:
        payload = _b64url_decode(payload_b64)
        signature = _b64url_decode(sig_b64)
    except (ValueError, base64.binascii.Error):
        return LicenseStatus(ok=False, reason="malformed license encoding")

    try:
        pub.verify(signature, payload)
    except InvalidSignature:
        return LicenseStatus(ok=False, reason="license signature does not verify (tampered?)")

    try:
        data = json.loads(payload)
        expires_at = int(data["expires_at"])
    except (ValueError, KeyError, TypeError):
        return LicenseStatus(ok=False, reason="license payload missing expires_at")

    client = str(data.get("client", ""))
    issued_at = int(data["issued_at"]) if "issued_at" in data else None
    features = tuple(str(f) for f in data.get("features", []))
    seconds_left = expires_at - _now()
    days_remaining = seconds_left / 86400.0

    if seconds_left <= 0:
        return LicenseStatus(
            ok=False,
            reason="license expired",
            client=client,
            expires_at=expires_at,
            issued_at=issued_at,
            days_remaining=days_remaining,
            features=features,
        )

    return LicenseStatus(
        ok=True,
        reason="valid",
        client=client,
        expires_at=expires_at,
        issued_at=issued_at,
        days_remaining=days_remaining,
        features=features,
    )
