"""Evidence capture — the transaction that proved a finding, made safe to publish.

A check proves a vulnerability by observing an :class:`HttpTransaction`. That exact
request/response pair is what a reviewer needs in order to reproduce the finding, so
we attach it to the :class:`~detection.engine.Finding` and render it in the report.

Two things have to happen first, and both happen *here* rather than in the executor:

**Redaction.** The proving request carries whatever credential the scan was
configured with — ``Authorization: Bearer …``, the session ``Cookie``, an API key
header. A report is a document that gets emailed around; publishing a live
credential in it is a real leak. We mask those headers, keeping a short prefix so a
reader can still tell *which* credential was in play. Bodies leak too — a login form
echoing ``password=…``, a JSON response carrying an ``access_token``, a JWT or an AWS
key id sitting in page markup — so :func:`redact_text` masks secret-shaped values in
request/response bodies and in every string the check stored in its ``evidence``.

**Truncation.** Response bodies run to megabytes. Findings are persisted as JSON and
inlined into a self-contained HTML report, so an uncapped body bloats the database
and the deliverable alike.

Why not do this in :class:`~scanner.executor.Executor`, at the point the transaction
is built? Because checks legitimately read the headers we would be masking:
``SecurityHeadersCheck`` inspects ``Set-Cookie`` to judge the ``HttpOnly``/``Secure``
flags, and would start reporting false findings against a redacted value. Likewise a
check keys on a marker in the raw body (a reflected break-out, a UNION token) — and a
marker that happened to ride in a parameter named ``token`` would be masked before
the comparison. The executor's transaction must stay verbatim for detection to work.
The Finding boundary is the first point where the transaction stops being an input
to analysis and becomes output for publication, so that is where it gets sanitised —
never in-flight, only on what is stored.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from typing import Any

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
DEFAULT_BODY_LIMIT = 32768

#: How much of a credential to leave readable, so the reader can identify which one
#: was used without being able to replay it.
_PREFIX_KEEP = 4

#: What every masked value ends with. Also the idempotence guard: a value already
#: carrying it is never re-masked.
REDACTED = "… [redacted]"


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
    preserved because it tells the reader what kind of auth was used. Idempotent: a
    value that already ends in the redaction marker is returned unchanged.
    """
    value = value.strip()
    if not value or value.endswith(REDACTED):
        return value
    scheme, _, rest = value.partition(" ")
    if rest and scheme.lower() in {"bearer", "basic", "digest", "negotiate", "token"}:
        return f"{scheme} {rest[:_PREFIX_KEEP]}{REDACTED}"
    return f"{value[:_PREFIX_KEEP]}{REDACTED}"


def redact_headers(
    headers: dict[str, str], extra: frozenset[str] | set[str] | None = None
) -> dict[str, str]:
    """Mask every credential-bearing header, preserving order and names."""
    sensitive = CREDENTIAL_HEADERS | {name.lower() for name in (extra or set())}
    return {
        name: (redact_value(value) if name.lower() in sensitive else value)
        for name, value in headers.items()
    }


# ------------------------------------------------------------------ body redaction
#
# Each rule is (pattern, replacer). Patterns capture the *secret* as group "s" and
# leave the surrounding syntax (key, quotes, scheme) in place so the reader still
# sees what kind of value was there. The replacer keeps a 4-char prefix, the same
# convention as ``redact_value``, and every rule refuses to touch a value that is
# already followed by the redaction marker — that is what makes ``redact_text``
# idempotent, which matters because ``dataclasses.replace`` re-runs the choke point.

#: Minimum length of a ``key=value`` secret before it is masked. Shorter values are
#: overwhelmingly probe payloads (``password=1'``, ``token=$(id)``), not
#: credentials, and masking them would defuse the very reproduction a reviewer
#: needs. Real tokens, passwords and keys are longer.
_MIN_PAIR_SECRET = 6

_PAIR_KEYS = (
    r"password|passwd|pwd|token|api[_-]?key|secret|client[_-]?secret|access[_-]?token|"
    r"refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?token|private[_-]?key"
)
# Cookie names whose value is a session (or CSRF) credential — masked wherever a
# ``name=value`` pair appears in a body: a TRACE echo, a debug dump, a JSON copy of
# the headers.
_SESSION_COOKIES = (
    r"phpsessid|jsessionid|asp\.net_sessionid|aspsessionid[a-z]*|sessionid|session_id|"
    r"sessid|sid|session|_session_id|connect\.sid|ci_session|laravel_session|"
    r"csrftoken|xsrf-token|_csrf|remember_me|auth"
)

_RULES: tuple[tuple[re.Pattern[str], Callable[[re.Match[str]], str]], ...] = ()


def _keep_prefix(m: re.Match[str]) -> str:
    """Replace group ``s`` of the match with its 4-char prefix plus the marker."""
    secret = m.group("s")
    start, end = m.span("s")
    text = m.string
    if text.startswith(REDACTED, end):
        return m.group(0)  # already masked on a previous pass
    return m.group(0)[: start - m.start()] + secret[:_PREFIX_KEEP] + REDACTED + m.group(0)[
        end - m.start() :
    ]


def _private_key(m: re.Match[str]) -> str:
    return f"{m.group('head')}\n{REDACTED.lstrip('… ')}\n{m.group('tail')}"


_RULES = (
    # PEM private-key blocks — the whole body between the armour lines. An
    # unterminated block (truncated body) is masked to the end of the text.
    (
        re.compile(
            r"(?P<head>-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----)"
            r"(?P<s>.*?)"
            r"(?P<tail>-----END (?:[A-Z ]+ )?PRIVATE KEY-----|\Z)",
            re.DOTALL,
        ),
        _private_key,
    ),
    # ``Authorization: Bearer <token>`` / ``Basic <b64>`` wherever it appears in text.
    (
        re.compile(
            r"(?i)\b(?:bearer|basic|digest|negotiate)\s+(?P<s>[A-Za-z0-9._~+/=-]{8,})"
        ),
        _keep_prefix,
    ),
    # JSON Web Tokens: three base64url segments, header always ``eyJ``.
    (
        re.compile(r"\b(?P<s>eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"),
        _keep_prefix,
    ),
    # AWS access key ids.
    (re.compile(r"\b(?P<s>(?:AKIA|ASIA)[0-9A-Z]{16})\b"), _keep_prefix),
    # Form / query pairs: ``password=…``, ``access_token=…`` (value runs to the next
    # delimiter). Case-insensitive on the key.
    (
        re.compile(
            rf"(?i)\b(?:{_PAIR_KEYS})=(?P<s>[^&\s\"'<>;…]{{{_MIN_PAIR_SECRET},}})"
        ),
        _keep_prefix,
    ),
    # JSON pairs: ``"password": "…"`` and the single-quoted / JS-object equivalents.
    (
        re.compile(
            rf"(?i)([\"'])(?:{_PAIR_KEYS})\1\s*:\s*([\"'])(?P<s>(?:(?!\2)[^\\…]|\\.)"
            rf"{{{_MIN_PAIR_SECRET},}})\2"
        ),
        _keep_prefix,
    ),
    # Session / CSRF cookie pairs (``Cookie:``/``Set-Cookie:`` echoed into a body).
    (
        re.compile(
            rf"(?i)\b(?:{_SESSION_COOKIES})=(?P<s>[^;&\s\"'<>…]{{{_MIN_PAIR_SECRET},}})"
        ),
        _keep_prefix,
    ),
)


def redact_text(text: str) -> str:
    """Mask secret-shaped values in free text (a body, a snippet, an evidence string).

    Covers JWTs, ``Bearer``/``Basic`` credentials, ``password=``/``token=``/
    ``api_key=``-style form and query pairs and their JSON equivalents, AWS access key
    ids, PEM private-key blocks, and session-cookie pairs. Keeps the 4-character
    prefix convention of :func:`redact_value`. Idempotent — running it over its own
    output changes nothing — and deliberately blind to short values, which are probe
    payloads rather than credentials (see ``_MIN_PAIR_SECRET``).

    Only ever applied to what is *stored*: the captured transaction and the evidence
    dict. Checks compare markers against the raw in-flight response, so a marker
    that happens to travel in a parameter called ``token`` is still matched.
    """
    if not text:
        return text
    for pattern, replacer in _RULES:
        text = pattern.sub(replacer, text)
    return text


def redact_evidence(evidence: Any) -> Any:
    """Return a copy of an evidence value with every string, at any depth, passed
    through :func:`redact_text`. Dict keys are left alone (``"password": "admin"`` in
    a default-credentials finding names the field, and the value there is the
    finding). Non-container, non-string leaves pass through untouched."""
    if isinstance(evidence, str):
        return redact_text(evidence)
    if isinstance(evidence, dict):
        return {k: redact_evidence(v) for k, v in evidence.items()}
    if isinstance(evidence, list):
        return [redact_evidence(v) for v in evidence]
    if isinstance(evidence, tuple):
        return tuple(redact_evidence(v) for v in evidence)
    return evidence


# --------------------------------------------------------------------- truncation
_TRUNCATION_MARKER = "[truncated "


def truncate_body(text: str, limit: int | None = None) -> str:
    """Cap a body, marking explicitly that it was cut rather than silently ending.

    The note states how many bytes were dropped and the original size:
    ``[truncated 1234 bytes; 34002 bytes total]``. Idempotent: an already-truncated
    body is returned unchanged, so capturing the same transaction twice (e.g. via
    ``dataclasses.replace`` when CVSS is stamped on) does not append a second marker
    or re-cut the body.
    """
    cap = body_limit() if limit is None else limit
    if len(text) <= cap or _TRUNCATION_MARKER in text[-96:]:
        return text
    dropped = len(text) - cap
    return f"{text[:cap]}\n{_TRUNCATION_MARKER}{dropped} bytes; {len(text)} bytes total]"


def capture(
    tx: HttpTransaction | None,
    *,
    extra_sensitive_headers: frozenset[str] | set[str] | None = None,
    limit: int | None = None,
) -> HttpTransaction | None:
    """Make a proving transaction safe to persist and publish.

    Returns a new :class:`HttpTransaction` with credentials masked on both sides
    (headers *and* bodies) and the response body capped. ``None`` passes through, so
    callers can hand us an unproven :attr:`ProbeResult.transaction` without a guard.
    """
    if tx is None:
        return None
    return HttpTransaction(
        method=tx.method,
        url=tx.url,
        status_code=tx.status_code,
        response_headers=redact_headers(tx.response_headers, extra_sensitive_headers),
        text=redact_text(truncate_body(tx.text, limit)),
        elapsed_ms=tx.elapsed_ms,
        request_headers=redact_headers(tx.request_headers, extra_sensitive_headers),
        request_body=(
            redact_text(truncate_body(tx.request_body, limit))
            if tx.request_body is not None
            else None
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
