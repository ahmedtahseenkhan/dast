"""Evidence capture — the transaction that proved a finding, made safe to publish.

A check proves a vulnerability by observing an :class:`HttpTransaction`. That exact
request/response pair is what a reviewer needs in order to reproduce the finding, so
we attach it to the :class:`~detection.engine.Finding` and render it in the report.

Two things have to happen first, and both happen *here* rather than in the executor:

**Redaction.** The proving request carries whatever credential the scan was
configured with — ``Authorization: Bearer …``, the session ``Cookie``, an API key
header. A report is a document that gets emailed around; publishing a live
credential in it is a real leak. We mask those headers, keeping a short prefix so a
reader can still tell *which* credential was in play.

**Truncation.** Response bodies run to megabytes. Findings are persisted as JSON and
inlined into a self-contained HTML report, so an uncapped body bloats the database
and the deliverable alike.

Why not do this in :class:`~scanner.executor.Executor`, at the point the transaction
is built? Because checks legitimately read the headers we would be masking:
``SecurityHeadersCheck`` inspects ``Set-Cookie`` to judge the ``HttpOnly``/``Secure``
flags, and would start reporting false findings against a redacted value. The
executor's transaction must stay verbatim for detection to work. The Finding
boundary is the first point where the transaction stops being an input to analysis
and becomes output for publication, so that is where it gets sanitised.
"""

from __future__ import annotations

import os

from scanner.transport import HttpTransaction

#: Request headers whose value is a credential. Matched case-insensitively.
CREDENTIAL_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-session-token",
    }
)

#: Default cap on a stored response body, in bytes.
DEFAULT_BODY_LIMIT = 8192

#: How much of a credential to leave readable, so the reader can identify which one
#: was used without being able to replay it.
_PREFIX_KEEP = 4


def body_limit() -> int:
    """Cap on stored response bodies. ``DAST_EVIDENCE_BODY_LIMIT`` overrides."""
    raw = os.environ.get("DAST_EVIDENCE_BODY_LIMIT", "")
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_BODY_LIMIT
    return value if value > 0 else DEFAULT_BODY_LIMIT


def redact_value(value: str) -> str:
    """Mask a credential, keeping a short readable prefix.

    ``Bearer eyJhbGciOi…`` becomes ``Bearer eyJh… [redacted]`` — enough to recognise
    the token, not enough to replay it. A scheme prefix (``Bearer``/``Basic``) is
    preserved because it tells the reader what kind of auth was used.
    """
    value = value.strip()
    if not value:
        return value
    scheme, _, rest = value.partition(" ")
    if rest and scheme.lower() in {"bearer", "basic", "digest", "negotiate", "token"}:
        return f"{scheme} {rest[:_PREFIX_KEEP]}… [redacted]"
    return f"{value[:_PREFIX_KEEP]}… [redacted]"


def redact_headers(
    headers: dict[str, str], extra: frozenset[str] | set[str] | None = None
) -> dict[str, str]:
    """Mask every credential-bearing header, preserving order and names."""
    sensitive = CREDENTIAL_HEADERS | {name.lower() for name in (extra or set())}
    return {
        name: (redact_value(value) if name.lower() in sensitive else value)
        for name, value in headers.items()
    }


_TRUNCATION_MARKER = "… truncated ("


def truncate_body(text: str, limit: int | None = None) -> str:
    """Cap a body, marking explicitly that it was cut rather than silently ending.

    Idempotent: an already-truncated body is returned unchanged, so capturing the
    same transaction twice (e.g. via ``dataclasses.replace`` when CVSS is stamped on)
    does not append a second marker or re-cut the body.
    """
    cap = body_limit() if limit is None else limit
    if len(text) <= cap or _TRUNCATION_MARKER in text[-64:]:
        return text
    return f"{text[:cap]}\n{_TRUNCATION_MARKER}{len(text)} bytes total)"


def capture(
    tx: HttpTransaction | None,
    *,
    extra_sensitive_headers: frozenset[str] | set[str] | None = None,
    limit: int | None = None,
) -> HttpTransaction | None:
    """Make a proving transaction safe to persist and publish.

    Returns a new :class:`HttpTransaction` with credentials masked on both sides and
    the response body capped. ``None`` passes through, so callers can hand us an
    unproven :attr:`ProbeResult.transaction` without a guard.
    """
    if tx is None:
        return None
    return HttpTransaction(
        method=tx.method,
        url=tx.url,
        status_code=tx.status_code,
        response_headers=redact_headers(tx.response_headers, extra_sensitive_headers),
        text=truncate_body(tx.text, limit),
        elapsed_ms=tx.elapsed_ms,
        request_headers=redact_headers(tx.request_headers, extra_sensitive_headers),
        request_body=(
            truncate_body(tx.request_body, limit) if tx.request_body is not None else None
        ),
    )


def to_dict(tx: HttpTransaction | None) -> dict | None:
    """Serialise a captured transaction for storage and the JSON report."""
    if tx is None:
        return None
    return {
        "method": tx.method,
        "url": tx.url,
        "status_code": tx.status_code,
        "response_headers": dict(tx.response_headers),
        "text": tx.text,
        "elapsed_ms": tx.elapsed_ms,
        "request_headers": dict(tx.request_headers),
        "request_body": tx.request_body,
    }


def from_dict(data: dict | None) -> HttpTransaction | None:
    """Rehydrate a stored transaction. Tolerates missing keys from older rows."""
    if not data:
        return None
    return HttpTransaction(
        method=data.get("method", "GET"),
        url=data.get("url", ""),
        status_code=int(data.get("status_code", 0)),
        response_headers=data.get("response_headers") or {},
        text=data.get("text", ""),
        elapsed_ms=float(data.get("elapsed_ms", 0.0)),
        request_headers=data.get("request_headers") or {},
        request_body=data.get("request_body"),
    )
