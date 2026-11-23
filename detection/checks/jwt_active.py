"""Active check: JWT signature-verification bypass, proven by token replay.

The passive :class:`~detection.checks.jwt_flaws.JwtFlawsCheck` reads deterministic
weaknesses straight out of a token (``alg=none``, a crackable HMAC secret, a missing
``exp``). What it *cannot* tell from a single observation is whether the server
actually validates the signature — a token might carry a fine HS256 signature while
the backend never checks it. That is only knowable by forging a token and watching
the target accept it.

This check is the active token-replay harness. For any input that carries a JWT (a
session cookie, an ``Authorization`` header, a token query/body field), it:

  1. establishes an **oracle** — the real token yields an *authenticated* response,
     and a structurally-valid but bogus token yields a *rejected* one that differs;
     if those two cannot be told apart, the endpoint gives us no signal and we bail;
  2. replays **forged** tokens through that same input and flags only when a forgery
     is accepted *identically to the real token*:

       * **recovered weak secret** — re-sign the claims (plus an innocuous marker
         claim) with the secret the wordlist recovered; acceptance proves an attacker
         can mint valid tokens.
       * **unsigned (``alg=none``)** — strip the signature and set ``alg=none`` with
         the original claims; acceptance proves the signature is not required.
       * **corrupted signature** — keep the algorithm but mangle the signature bytes;
         acceptance proves the signature is present but never verified.

Every finding is ``verified=True`` and carries the proving transaction — the target
accepted a token we forged. No claims are escalated and no data is written, so the
replay is intrusive but not destructive. The passive findings are unchanged.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid

from scanner.inputs import InjectableInput
from scanner.transport import HttpTransaction, Prober, mutate

from ..cvss import AUTH_BYPASS
from ..engine import Finding, RiskClass, Severity
from .base import ActiveCheck, finding_for_input
from .jwt_flaws import (
    _HASHES,
    _JWT_RE,
    _b64url_encode,
    _crack_hmac,
    _decode_json,
    jose_header,
)

_REMEDIATION = (
    "Verify the JWT signature on every request against a pinned algorithm and key "
    "held server-side — reject alg=none, reject an algorithm the server did not "
    "issue, and reject any token whose signature does not validate. Sign with a "
    "strong secret or asymmetric keys, and rotate the current key: it must be treated "
    "as compromised now that a forged token was accepted."
)


def _sign_hmac(header: dict, claims: dict, secret: str, alg: str) -> str:
    hash_fn = _HASHES.get(alg.upper(), hashlib.sha256)
    signing_input = (
        _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + _b64url_encode(json.dumps(claims, separators=(",", ":")).encode())
    )
    sig = _b64url_encode(hmac.new(secret.encode(), signing_input.encode("ascii"), hash_fn).digest())
    return f"{signing_input}.{sig}"


def _unsigned(header: dict, claims: dict) -> str:
    """The same claims, re-headed as ``alg=none`` with an empty signature."""
    forged_header = {**header, "alg": "none"}
    signing_input = (
        _b64url_encode(json.dumps(forged_header, separators=(",", ":")).encode())
        + "."
        + _b64url_encode(json.dumps(claims, separators=(",", ":")).encode())
    )
    return f"{signing_input}."


def _corrupt_signature(token: str) -> str | None:
    """The token with its signature segment mangled — same header and claims."""
    signing_input, _, signature = token.rpartition(".")
    if not signing_input or not signature:
        return None
    # Flip the segment to something the same shape but certain not to validate.
    corrupted = ("A" if signature[0] != "A" else "B") + signature[1:]
    return f"{signing_input}.{corrupted}"


def _bogus_token(header: dict) -> str:
    """A structurally-valid token for a user that does not exist, with an invalid
    signature — the 'rejected' arm of the oracle."""
    forged_header = {**header, "alg": header.get("alg") or "HS256"}
    signing_input = (
        _b64url_encode(json.dumps(forged_header, separators=(",", ":")).encode())
        + "."
        + _b64url_encode(
            json.dumps({"sub": f"dast-nonexistent-{uuid.uuid4().hex}"}).encode()
        )
    )
    return f"{signing_input}.{_b64url_encode(uuid.uuid4().bytes)}"


class JwtActiveVerificationCheck(ActiveCheck):
    check_id = "jwt-signature-not-verified"
    name = "JWT signature not verified (active token replay)"
    cwe = "CWE-347"
    owasp = "A02:2021 Cryptographic Failures"
    severity = Severity.CRITICAL
    risk_class = RiskClass.INTRUSIVE  # replays forged tokens; sends no destructive write
    cvss = AUTH_BYPASS

    def applies_to(self, inp: InjectableInput) -> bool:
        # Only inputs whose observed value actually carries a JWT are worth replaying:
        # a session cookie, an Authorization header, or a token query/body/path field.
        return bool(inp.example_value) and _JWT_RE.search(inp.example_value) is not None

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        match = _JWT_RE.search(inp.example_value)
        if match is None:
            return []
        token = match.group(0)
        parts = token.split(".")
        if len(parts) != 3:
            return []
        header = jose_header(parts[0])
        claims = _decode_json(parts[1])
        if header is None or claims is None:
            return []  # not a JWT: an eyJ string, or a signed session cookie

        # Build the oracle: the real token is accepted; a bogus token is rejected.
        valid = await self._observe(inp, token, prober)
        rejected = await self._observe(inp, _bogus_token(header), prober)
        if valid is None or rejected is None or valid.shape == rejected.shape:
            return []  # no usable authenticated-vs-rejected signal → cannot conclude

        alg = str(header.get("alg", "")).strip()

        # Strongest first: a recovered secret lets us mint tokens the server trusts.
        secret = _crack_hmac(token, alg) if alg.upper() in _HASHES else None
        if secret is not None:
            forged = _sign_hmac({**header}, {**claims, "dast_forged": 1}, secret, alg)
            hit = await self._observe(inp, forged, prober)
            if hit is not None and hit.shape == valid.shape:
                return [self._finding(inp, "weak-secret-forgery", forged, alg, hit.tx)]

        # alg=none: the signature is not required at all.
        forged_none = _unsigned(header, claims)
        hit = await self._observe(inp, forged_none, prober)
        if hit is not None and hit.shape == valid.shape:
            return [self._finding(inp, "alg-none", forged_none, alg, hit.tx)]

        # Corrupted signature: the algorithm is honoured but the signature is ignored.
        forged_bad = _corrupt_signature(token)
        if forged_bad is not None:
            hit = await self._observe(inp, forged_bad, prober)
            if hit is not None and hit.shape == valid.shape:
                return [self._finding(inp, "unverified-signature", forged_bad, alg, hit.tx)]
        return []

    class _Observation:
        __slots__ = ("shape", "tx")

        def __init__(self, shape: tuple[int, str], tx: HttpTransaction) -> None:
            self.shape = shape
            self.tx = tx

    async def _observe(
        self, inp: InjectableInput, token: str, prober: Prober
    ) -> _Observation | None:
        res = await prober.send(mutate(inp, token))
        if not res.ok or res.transaction is None:
            return None
        tx = res.transaction
        # Strip every JWT-looking substring so a reflected token can't fake a
        # difference between the arms of the oracle.
        body = _JWT_RE.sub("", tx.text or "")
        return self._Observation((tx.status_code, body.strip()), tx)

    def _finding(
        self,
        inp: InjectableInput,
        technique: str,
        forged_token: str,
        alg: str,
        tx: HttpTransaction,
    ) -> Finding:
        detail = {
            "weak-secret-forgery": (
                "A token re-signed with the secret recovered from a common-secret "
                "wordlist was accepted as authenticated — an attacker can mint valid "
                "tokens for any user."
            ),
            "alg-none": (
                "A token re-headed as alg=none with an empty signature was accepted "
                "as authenticated — the server does not require a signature."
            ),
            "unverified-signature": (
                "A token with a deliberately corrupted signature was accepted as "
                "authenticated — the signature is present but never verified."
            ),
        }[technique]
        return finding_for_input(
            self,
            inp,
            title="JWT signature is not verified (forged token accepted)",
            confidence=1.0,
            severity=Severity.CRITICAL,
            evidence={
                "technique": technique,
                "observed_algorithm": alg or "(absent)",
                "forged_token_preview": forged_token[:16] + "…" + forged_token[-8:],
                "detail": detail,
                "note": (
                    "Proven by replay: the target returned the authenticated response "
                    "for a token this scanner forged, and rejected a control token, so "
                    "the acceptance is not incidental."
                ),
            },
            remediation=_REMEDIATION,
            transaction=tx,
            verified=True,
        )
