"""TOTP (RFC 6238) and MFA recovery codes, stdlib only.

SHA-1, 6 digits, 30-second step — the parameters every authenticator app defaults
to; anything else silently fails in some of them. A code is accepted for the
current step and one step either side (clock drift), and the caller records the
matched step so the same code can never be accepted twice.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote, urlencode

DIGITS = 6
STEP_SECONDS = 30
WINDOW = 1  # accept ±1 step
RECOVERY_CODE_COUNT = 10


def new_secret() -> str:
    """A 160-bit secret, base32 without padding (what otpauth URIs carry)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _key(secret_b32: str) -> bytes:
    cleaned = secret_b32.strip().replace(" ", "").upper()
    return base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))


def hotp(secret_b32: str, counter: int) -> str:
    """RFC 4226 HOTP value for a counter."""
    digest = hmac.new(_key(secret_b32), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10**DIGITS)).zfill(DIGITS)


def current_step(at: float | None = None) -> int:
    return int((time.time() if at is None else at) // STEP_SECONDS)


def totp(secret_b32: str, at: float | None = None) -> str:
    return hotp(secret_b32, current_step(at))


def match_step(
    secret_b32: str, code: str, at: float | None = None, last_step: int | None = None
) -> int | None:
    """The time step ``code`` is valid for, or None.

    Every candidate step is compared (no early exit) with ``compare_digest``, and
    steps at or before ``last_step`` are refused, so a code observed once cannot be
    replayed within its validity window.
    """
    code = (code or "").strip().replace(" ", "")
    if len(code) != DIGITS or not code.isdigit():
        return None
    now = current_step(at)
    matched: int | None = None
    for step in range(now - WINDOW, now + WINDOW + 1):
        if hmac.compare_digest(hotp(secret_b32, step), code) and matched is None:
            matched = step
    if matched is None or (last_step is not None and matched <= last_step):
        return None
    return matched


def otpauth_uri(secret_b32: str, account: str, issuer: str = "NovaScan") -> str:
    label = quote(f"{issuer}:{account}", safe="")
    query = urlencode({
        "secret": secret_b32, "issuer": issuer, "algorithm": "SHA1",
        "digits": DIGITS, "period": STEP_SECONDS,
    })
    return f"otpauth://totp/{label}?{query}"


# ------------------------------------------------------------ recovery codes
_RECOVERY_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o, 1/l/i


def new_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """``xxxx-xxxx-xxxx-xxxx`` codes: 16 symbols of a 31-letter alphabet, ~79 bits."""
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(16))
        codes.append("-".join(raw[i:i + 4] for i in range(0, 16, 4)))
    return codes


def normalize_recovery_code(code: str) -> str:
    return "".join(c for c in (code or "").lower() if c.isalnum())


def hash_recovery_code(code: str) -> str:
    return hashlib.sha256(
        b"novascan-recovery:" + normalize_recovery_code(code).encode("ascii", "ignore")
    ).hexdigest()
