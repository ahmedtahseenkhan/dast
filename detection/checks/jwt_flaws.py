"""Passive check: JSON Web Token (JWT) weaknesses.

Decodes JWTs the application emits (``Set-Cookie``, response body) or accepts
(request ``Authorization`` / ``Cookie``) and flags deterministic weaknesses:

  * **alg=none** — the token is unsigned, so anyone can forge its claims.  (CWE-347)
  * **weak HMAC secret** — the HS256/384/512 signing key is recoverable from a
    small wordlist. We *recover the key*, so this is proof, not suspicion. (CWE-347)
  * **no expiry** — the token carries no ``exp`` claim and never times out. (CWE-613)

This needs no extra traffic and no verification pass: reading ``alg=none`` out of a
real token, or reproducing its signature with a guessed key, is the proof. The
signature flaws are therefore emitted at confidence 1.0.

SECURITY: the raw token is a live credential — evidence stores only the decoded
header, the non-secret claim names, and (for a cracked key) the recovered secret;
the token string itself is truncated.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re

from scanner.transport import HttpTransaction

from ..cvss import CONDITIONAL_TAKEOVER
from ..engine import Finding, Severity
from .base import PassiveCheck

# A JWT is three base64url segments separated by dots; the header segment always
# starts ``eyJ`` (base64url of ``{"``). The signature segment may be empty (alg=none).
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")

# Small, high-signal wordlist of secrets seen in tutorials, defaults, and leaks.
# Kept short on purpose — a hit is a real, severe finding; a miss costs nothing.
_WEAK_SECRETS = (
    "secret", "secretkey", "secret_key", "your-256-bit-secret", "your_secret_key",
    "password", "passw0rd", "123456", "12345678", "changeme", "change-me",
    "admin", "root", "test", "jwt", "jwtsecret", "jwt_secret", "jwtkey",
    "key", "private", "signature", "token", "auth", "supersecret", "s3cr3t",
    "qwerty", "letmein", "default", "example", "demo", "dev", "development",
    "hunter2", "0000", "1234567890", "mysecret", "my-secret", "app_secret",
)

_HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}

_REMEDIATION_SIG = (
    "Sign tokens with a strong, high-entropy secret (or asymmetric keys) and reject "
    "tokens whose alg does not match the server's expectation. Never accept "
    "alg=none, and pin the algorithm server-side rather than trusting the token "
    "header. Rotate the signing key now — it must be treated as compromised."
)
_REMEDIATION_EXP = (
    "Include a short-lived `exp` claim and validate it on every request; pair "
    "long-lived refresh tokens with server-side revocation."
)
_REMEDIATION_KEYSRC = (
    "Never resolve the token's signing key from token-controlled fields. Ignore "
    "`jku`/`x5u`/`kid` for key lookup, or restrict `kid` to an allow-list and `jku`/"
    "`x5u` to a fixed trusted URL. Pin the algorithm and key server-side."
)
# Characters in a `kid` that hint the value is used to load a key from a path, file,
# or SQL lookup — i.e. an injectable key-selector.
_KID_INJECTABLE = re.compile(r"[/\\']|\.\.|;|--|\bunion\b|\.pem\b|\.key\b", re.IGNORECASE)


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _decode_json(segment: str) -> dict | None:
    try:
        obj = json.loads(_b64url_decode(segment))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None
    return obj if isinstance(obj, dict) else None


def jose_header(segment: str) -> dict | None:
    """The token's header, if the segment is a JOSE (JWT/JWS/JWE) header: a JSON
    object that names its algorithm, as RFC 7515 4.1.1 requires of every one.

    Base64 JSON with dots is not enough. Starlette's and Flask's signed session cookie
    (itsdangerous: ``base64(json).timestamp.signature``) has that shape, and a FastAPI
    app's session was reported as "JWT without an expiration (exp) claim", its
    contents — the session's CSRF token among them — printed as the JWT "header"
    (precision suite, 2026-11-22)."""
    header = _decode_json(segment)
    if header is None or not isinstance(header.get("alg"), str):
        return None
    return header


def _lower_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k.lower(): v for k, v in headers.items()}


def _crack_hmac(token: str, alg: str) -> str | None:
    """Return the signing secret if it is in the wordlist, else None."""
    hash_fn = _HASHES.get(alg.upper())
    if hash_fn is None:
        return None
    signing_input, _, signature = token.rpartition(".")
    if not signature:
        return None
    for secret in _WEAK_SECRETS:
        expected = _b64url_encode(
            hmac.new(secret.encode(), signing_input.encode("ascii"), hash_fn).digest()
        )
        if hmac.compare_digest(expected, signature):
            return secret
    return None


class JwtFlawsCheck(PassiveCheck):
    check_id = "jwt-weakness"
    name = "Weak JSON Web Token (JWT)"
    cwe = "CWE-347"
    also_cwes = ("CWE-613",)
    owasp = "A02:2021 Cryptographic Failures"
    severity = Severity.HIGH
    cvss = CONDITIONAL_TAKEOVER

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        for token, source in self._tokens(tx):
            header_seg, _, _ = token.partition(".")
            _, payload_seg, _ = token.split(".", 2)
            header = jose_header(header_seg)
            if header is None:
                continue  # not a JWT: a random eyJ string, or a signed session cookie
            key = token.split(".", 1)[0] + token.rsplit(".", 1)[-1]
            if key in seen:
                continue
            seen.add(key)
            claims = _decode_json(payload_seg) or {}
            findings.extend(self._analyze(tx, token, source, header, claims))
        return findings

    def _tokens(self, tx: HttpTransaction) -> list[tuple[str, str]]:
        """Every JWT-looking string in the transaction, tagged with where it came from."""
        out: list[tuple[str, str]] = []
        req = _lower_headers(tx.request_headers)
        resp = tx.response_headers  # already lower-cased by the executor

        authz = req.get("authorization", "")
        if authz[:7].lower() == "bearer ":
            out += [(t, "request Authorization header") for t in _JWT_RE.findall(authz[7:])]
        out += [(t, "request Cookie") for t in _JWT_RE.findall(req.get("cookie", ""))]
        out += [(t, "Set-Cookie") for t in _JWT_RE.findall(resp.get("set-cookie", ""))]
        out += [(t, "response body") for t in _JWT_RE.findall(tx.text or "")]
        return out

    def _analyze(
        self, tx: HttpTransaction, token: str, source: str, header: dict, claims: dict
    ) -> list[Finding]:
        alg = str(header.get("alg", "")).strip()
        findings: list[Finding] = []
        base_ev = {
            "source": source,
            "algorithm": alg or "(absent)",
            "header": header,
            "claim_names": sorted(claims.keys()),
            "token_preview": token[:12] + "…" + token[-8:] if len(token) > 24 else token,
        }

        if alg.lower() == "none":
            findings.append(
                self._finding(
                    tx, "JWT accepts alg=none (unsigned token)", Severity.HIGH,
                    "CWE-347", {**base_ev, "issue": "alg=none — token is unsigned"},
                    _REMEDIATION_SIG,
                )
            )
        elif alg.upper() in _HASHES:
            secret = _crack_hmac(token, alg)
            if secret is not None:
                findings.append(
                    self._finding(
                        tx, "JWT signed with a weak, guessable secret", Severity.CRITICAL,
                        "CWE-347",
                        {**base_ev, "recovered_secret": secret,
                         "issue": "HMAC signing key recovered from a common-secret wordlist"},
                        _REMEDIATION_SIG,
                    )
                )

        # Key-source injection: a token header that selects its own verification key
        # (jku/x5u fetch a key by URL; a path/SQL-shaped kid selects one server-side).
        for hdr in ("jku", "x5u"):
            if header.get(hdr):
                findings.append(
                    self._finding(
                        tx, f"JWT header controls the signing key source ({hdr})",
                        Severity.MEDIUM, "CWE-347",
                        {**base_ev, "issue": f"{hdr}={header[hdr]}",
                         "note": "An attacker who controls this URL can supply their own "
                         "verification key and forge tokens.",
                         "verification": f"Confirm the server fetches its key from the "
                         f"token's {hdr} rather than a pinned key set (point it at a "
                         "collaborator URL and watch for the fetch)."},
                        _REMEDIATION_KEYSRC, confidence=0.6, verified=False,
                    )
                )
        kid = header.get("kid")
        if isinstance(kid, str) and _KID_INJECTABLE.search(kid):
            findings.append(
                self._finding(
                    tx, "JWT kid looks injectable (key-selector injection)",
                    Severity.MEDIUM, "CWE-347",
                    {**base_ev, "issue": f"kid={kid}",
                     "note": "The kid is used to load a key and carries path/SQL "
                     "metacharacters — test for directory traversal / SQL injection in "
                     "key selection.",
                     "verification": "Re-sign a token with a kid pointing at a known "
                     "file (e.g. /dev/null) or a SQL payload and confirm it is accepted."},
                    _REMEDIATION_KEYSRC, confidence=0.5, verified=False,
                )
            )

        if "exp" not in claims:
            findings.append(
                self._finding(
                    tx, "JWT without an expiration (exp) claim", Severity.LOW,
                    "CWE-613",
                    {**base_ev, "issue": "no exp claim — the token never expires"},
                    _REMEDIATION_EXP,
                    owasp="A07:2021 Identification and Authentication Failures",
                )
            )
        return findings

    def _finding(
        self, tx: HttpTransaction, title: str, severity: Severity, cwe: str,
        evidence: dict, remediation: str, owasp: str | None = None,
        confidence: float = 1.0, verified: bool = True,
    ) -> Finding:
        # alg=none, a recovered HMAC secret and a missing exp are read straight out of
        # the token — observed facts. The key-source findings are hints.
        return Finding(
            check_id=self.check_id,
            title=title,
            severity=severity,
            confidence=confidence,
            cwe=cwe,
            target_url=tx.url,
            location="jwt",
            method=tx.method,
            owasp=owasp or self.owasp,
            evidence=evidence,
            remediation=remediation,
            verified=verified,
        )
