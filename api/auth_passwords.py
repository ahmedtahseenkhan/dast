"""Password hashing and the local-account password policy.

The policy is deliberately simple and explainable to an auditor: a minimum length,
three of four character classes, not containing the username, and not on a bundled
list of the most common passwords. The list ships with the package (``api/data``) so
checking a password never makes a network call and never sends the password
anywhere.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from functools import lru_cache
from pathlib import Path

_PBKDF2_ITERATIONS = 200_000
_COMMON_PASSWORDS = Path(__file__).parent / "data" / "common_passwords.txt"


class PasswordPolicyError(ValueError):
    """A password that fails the policy; ``problems`` lists every reason."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = problems
        super().__init__("password does not meet the policy: " + "; ".join(problems))


def hash_password(password: str, salt: str) -> str:
    """Salted PBKDF2-HMAC-SHA256 (stdlib, no external dependency)."""
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), _PBKDF2_ITERATIONS
    ).hex()


def new_salt() -> str:
    return secrets.token_hex(16)


# A fixed hash to compare against when the username is unknown, so the request
# costs one PBKDF2 derivation plus one compare_digest either way and response time
# does not reveal which usernames exist.
_DUMMY_SALT = "00" * 16
_DUMMY_HASH = hash_password("novascan-dummy-password", _DUMMY_SALT)


def verify_password(password: str, stored_hash: str | None, salt: str | None) -> bool:
    """Constant-time verification. An account with no local password (SSO or SCIM
    provisioned) still pays for a derivation and never matches."""
    if not stored_hash or not salt:
        hmac.compare_digest(_DUMMY_HASH, hash_password(password or "", _DUMMY_SALT))
        return False
    try:
        got = hash_password(password or "", salt)
    except ValueError:  # a corrupt salt must not become a 500 or a bypass
        return False
    return hmac.compare_digest(stored_hash, got)


def burn_dummy_hash(password: str) -> None:
    """Spend the same work as a real verification (unknown or locked account)."""
    hmac.compare_digest(_DUMMY_HASH, hash_password(password or "", _DUMMY_SALT))


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def min_length() -> int:
    # Never below 8, whatever the environment says: a typo must not disable it.
    return max(8, _env_int("DAST_PASSWORD_MIN_LENGTH", 12))


@lru_cache(maxsize=1)
def common_passwords() -> frozenset[str]:
    try:
        lines = _COMMON_PASSWORDS.read_text(encoding="utf-8").splitlines()
    except OSError:
        return frozenset()
    return frozenset(
        line.strip().lower() for line in lines if line.strip() and not line.startswith("#")
    )


def policy_problems(password: str, username: str = "") -> list[str]:
    """Every way ``password`` fails the policy (empty list = acceptable)."""
    problems: list[str] = []
    password = password or ""
    length = min_length()
    if len(password) < length:
        problems.append(f"must be at least {length} characters")
    classes = sum((
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ))
    if classes < 3:
        problems.append(
            "must use at least 3 of: lowercase, uppercase, digits, symbols"
        )
    name = (username or "").strip().lower()
    if name and len(name) >= 3 and name in password.lower():
        problems.append("must not contain the username")
    if password.lower() in common_passwords():
        problems.append("is too common")
    return problems


def check_policy(password: str, username: str = "") -> None:
    problems = policy_problems(password, username)
    if problems:
        raise PasswordPolicyError(problems)


def generate_password() -> str:
    """A random password that always satisfies the policy (seed accounts)."""
    while True:
        candidate = secrets.token_urlsafe(18) + "-9aZ"
        if not policy_problems(candidate):
            return candidate
