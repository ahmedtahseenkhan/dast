"""Whether reaching a finding needs a login: CVSS Privileges Required from evidence.

A check stamps its class's CVSS vector on a finding, and most say PR:N: anyone can
reach the weakness. In an authenticated scan that is a guess, and often wrong.
app.nexusline.io's API answers 401 to a request without a session, yet its findings
were scored as reachable by anyone (the GRC review of 2026-11-16).

So after an authenticated scan each finding's request is sent once more with no
credentials, from an engine with an empty cookie jar, once per endpoint:

* an auth challenge from the application (401, 403, a redirect to a login page, or a
  login form where the signed-in response had none) means a login is needed: PR:L,
  and the severity follows the score down when it leaves its band;
* the application serving the request means it is reachable without one, and the
  score stands;
* anything else (a timeout, a WAF block, a rate limit) leaves the finding as it was.

The result is recorded as ``evidence["login_required"]`` either way, and the issue
list and the executive brief read their exposure from it.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Mapping
from urllib.parse import urlsplit

from scanner.transport import HttpTransaction, Prober, ProbeRequest

from .cvss import PrivilegesRequired
from .engine import Finding, Severity
from .responder import is_application
from .scoring import RATED_APART, band
from .signed_in import refusal_in_text
from .verify import replay_request

#: A login form in the page: ``<input type=password>``.
PASSWORD_FIELD_HTML = re.compile(r"""<input[^>]*type=['"]?password""", re.IGNORECASE)

#: Endpoints replayed per scan. Findings cluster on few endpoints; the rest keep the
#: score their check gave them.
MAX_ENDPOINTS = 40

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def needs_login(
    status: int, headers: Mapping[str, str], body: str, *, signed_in_body: str | None = None
) -> bool:
    """True when a response is an auth challenge: 401, 403, a redirect to a login
    page, or a login form (one the signed-in response did not have: a finding on the
    login page itself is no evidence that the page needs a login)."""
    if status in (401, 403):
        return True
    location = next((v for k, v in headers.items() if k.lower() == "location"), "")
    if status in (301, 302, 303, 307, 308) and "login" in location.lower():
        return True
    if 200 <= status < 300 and refusal_in_text(body) and not refusal_in_text(signed_in_body or ""):
        return True  # "Access denied" with a 200, where the signed-in page had none
    if PASSWORD_FIELD_HTML.search(body or "") is None:
        return False
    return signed_in_body is None or PASSWORD_FIELD_HTML.search(signed_in_body) is None


def _endpoint(f: Finding) -> tuple[str, str] | None:
    tx = f.transaction
    if tx is None:
        return None
    parts = urlsplit(tx.url)
    return tx.method.upper(), f"{parts.scheme}://{parts.netloc}{parts.path}"


def _applies(f: Finding) -> bool:
    return (
        f.kind != "note"
        and f.cvss is not None
        and f.cvss.privileges_required == PrivilegesRequired.NONE
        and f.transaction is not None
        and f.observed_at != "edge"
    )


def _with_login(f: Finding, why: str) -> Finding:
    assert f.cvss is not None
    metrics = dataclasses.replace(f.cvss, privileges_required=PrivilegesRequired.LOW)
    severity = f.severity
    rated = band(metrics)
    # The score's band and the severity agree everywhere else (detection/scoring.py);
    # a lower score that left the band would be put back to the PR:N branch vector.
    if (
        f.check_id not in RATED_APART
        and rated != str(f.severity)
        and _SEVERITY_RANK.get(rated, 9) > _SEVERITY_RANK.get(str(f.severity), 9)
    ):
        severity = Severity(rated)
    return dataclasses.replace(
        f, cvss=metrics, severity=severity,
        evidence={**(f.evidence or {}), "login_required": True, "login_check": why},
    )


def _without_login(f: Finding, why: str) -> Finding:
    return dataclasses.replace(
        f, evidence={**(f.evidence or {}), "login_required": False, "login_check": why}
    )


async def mark_login_required(findings: list[Finding], anonymous: Prober) -> list[Finding]:
    """``findings`` with PR and ``evidence["login_required"]`` set from one request
    per endpoint sent through ``anonymous``, a prober that carries no credentials."""
    verdicts: dict[tuple[str, str], tuple[bool, str] | None] = {}
    for f in findings:
        key = _endpoint(f) if _applies(f) else None
        if key is None or key in verdicts:
            continue
        if len(verdicts) >= MAX_ENDPOINTS:
            break
        request = replay_request(f)
        if not isinstance(request, ProbeRequest):
            verdicts[key] = None
            continue
        verdicts[key] = await _ask(anonymous, request, f.transaction)
    out = []
    for f in findings:
        key = _endpoint(f) if _applies(f) else None
        verdict = verdicts.get(key) if key is not None else None
        if verdict is None:
            out.append(f)
        elif verdict[0]:
            out.append(_with_login(f, verdict[1]))
        else:
            out.append(_without_login(f, verdict[1]))
    return out


async def _ask(
    anonymous: Prober, request: ProbeRequest, signed_in: HttpTransaction | None
) -> tuple[bool, str] | None:
    try:
        result = await anonymous.send(request)
    except Exception:  # noqa: BLE001 — a failed replay leaves the score as the check set it
        return None
    tx = result.transaction
    if not result.ok or tx is None or not is_application(tx):
        return None
    signed_in_body = signed_in.text if signed_in is not None else None
    if needs_login(tx.status_code, tx.response_headers or {}, tx.text or "",
                   signed_in_body=signed_in_body):
        return True, f"Sent without a login, the request was answered {tx.status_code}."
    if tx.status_code < 400:
        return False, (f"Sent without a login, the application served it "
                       f"({tx.status_code}).")
    return None
