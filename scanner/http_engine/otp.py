"""One-time codes for a login that asks for one after the password (RFC 6238 TOTP).

A test account with MFA on can be scanned with its authenticator secret: the base32
string an app shows under "can't scan the QR code", or the ``secret=`` of its
``otpauth://`` link. The scanner computes the current code at each sign-in, including
the re-logins the session keeper makes mid-scan.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
import time
from urllib.parse import parse_qs, urlsplit

_ALGORITHMS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}

#: Names, ids and labels of a one-time-code field (the browser login reads the same).
OTP_FIELD = re.compile(
    r"otp|one.?time|verification.?code|authentication.?code|security.?code|passcode|"
    r"mfa|2fa|totp|authenticator|two.?factor|\bcode\b",
    re.IGNORECASE,
)


def normalize_secret(raw: str) -> str:
    """The base32 secret from what a person pastes: the secret itself (any case,
    spaces or dashes), or a whole ``otpauth://`` link."""
    raw = (raw or "").strip()
    if raw.lower().startswith("otpauth://"):
        raw = (parse_qs(urlsplit(raw).query).get("secret") or [""])[0]
    return re.sub(r"[\s-]", "", raw).upper()


def valid_secret(raw: str) -> bool:
    try:
        _key(normalize_secret(raw))
    except ValueError:
        return False
    return bool(normalize_secret(raw))


def _key(secret: str) -> bytes:
    try:
        return base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    except (ValueError, base64.binascii.Error) as exc:  # type: ignore[attr-defined]
        raise ValueError("the one-time-code secret is not base32") from exc


def totp(secret: str, *, at: float | None = None, digits: int = 6, period: int = 30,
         algorithm: str = "SHA1") -> str:
    """The code an authenticator app shows for ``secret`` at ``at`` (now)."""
    digest_fn = _ALGORITHMS.get(algorithm.upper())
    if digest_fn is None:
        raise ValueError(f"unknown one-time-code algorithm {algorithm!r}")
    counter = int((time.time() if at is None else at) // period)
    digest = hmac.new(_key(normalize_secret(secret)), struct.pack(">Q", counter),
                      digest_fn).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)
