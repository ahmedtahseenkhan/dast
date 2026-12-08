"""Re-verification: replay a finding's proving request and confirm its marker.

A finding's ``verified`` flag (see :class:`~detection.engine.Finding`) records that
the check saw a positive signal *at scan time*. Evidence ages — a WAF rule lands, a
page changes, a flaky endpoint stops flaking — so before a report goes out it is
worth asking the target once more. :func:`reverify` does exactly that for the
findings whose proof is a **marker** that a single replayed response either shows or
does not: a reflected break-out, a UNION token, a vendor SQL/XPath/LDAP/NoSQL error
string, a shell-computed number, an injected response header, ``/etc/passwd``
contents.

Deliberately lightweight and bounded:

* **HIGH/CRITICAL only**, and at most ``max_replays`` requests — this is a final
  confidence pass, not a second scan.
* **One replay**, no re-detection. A finding whose proof needs a *pair* of requests
  (boolean/time-based differentials) or an out-of-band callback is left untouched.
* **Only what can be replayed faithfully.** The executor captures the proving URL
  and headers but not a form body, so a finding whose payload rode in a POST body
  cannot be rebuilt without guessing at sibling fields — and a guessed replay that
  fails would wrongly *downgrade* a real finding. Such findings are skipped and say
  so in ``evidence["reverify_skipped"]``; they are never marked unverified here.

Opt-in: nothing in the orchestrator calls this. The API/CLI layer can run it after
``LocalDetectionEngine.run`` with the same scope-guarded prober::

    findings = await engine.run(prober, inputs, endpoints)
    findings = await reverify(findings, prober)

Every re-verified finding carries ``evidence["reverified"]`` (True/False) and has
``verified`` set to the same value; a transport failure records
``evidence["reverify_error"]`` and leaves ``verified`` as the check set it.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import replace

from scanner.transport import HttpTransaction, Prober, ProbeRequest

from .engine import Finding, Severity
from .evidence import REDACTED
from .payloads.traversal import PASSWD_SIG
from .responder import not_application

#: Findings below this band are not worth a replay in a final confidence pass.
_BANDS = frozenset({Severity.HIGH, Severity.CRITICAL})

#: Default ceiling on replays per call.
DEFAULT_MAX_REPLAYS = 50

#: Input locations whose payload is carried entirely by the stored URL, so the
#: proving request can be rebuilt verbatim from the transaction alone.
_URL_CARRIED = frozenset({"query", "path"})

_Proof = Callable[[HttpTransaction], bool]


def _header_blob(tx: HttpTransaction) -> str:
    return "\n".join(f"{k}: {v}" for k, v in tx.response_headers.items())


def _contains(marker: str, *, headers_too: bool = False, fold: bool = False) -> _Proof:
    def proof(tx: HttpTransaction) -> bool:
        hay = tx.text or ""
        if headers_too:
            hay = f"{hay}\n{_header_blob(tx)}"
        if fold:
            return marker.lower() in hay.lower()
        return marker in hay

    return proof


def _header_present(name: str) -> _Proof:
    want = name.lower()

    def proof(tx: HttpTransaction) -> bool:
        return any(k.lower() == want for k in tx.response_headers)

    return proof


def proof_for(finding: Finding) -> _Proof | None:
    """The single-response predicate that re-proves ``finding``, or ``None`` when its
    evidence carries no replayable marker.

    Reads the evidence keys the checks store their proof under — see
    ``reflected_xss`` (``verification_proof``), ``sqli`` (``verification_proof`` /
    ``surfaced_token`` / ``error_signature``), ``command_injection`` / ``ssti`` /
    ``code_injection`` (``verification_proof``), ``crlf`` (``verification_header`` /
    ``injected_header``),
    ``deserialization_active`` (``error_marker``) and ``path_traversal`` (the
    ``/etc/passwd`` signature).
    """
    ev = finding.evidence or {}
    if finding.check_id == "path-traversal":
        return lambda tx: PASSWD_SIG.search(tx.text or "") is not None
    proof = ev.get("verification_proof")
    if isinstance(proof, str) and proof:
        return _contains(proof, headers_too=True)
    token = ev.get("surfaced_token")
    if isinstance(token, str) and token:
        return _contains(token)
    for key in ("error_signature", "error_marker"):
        sig = ev.get(key)
        if isinstance(sig, str) and sig:
            return _contains(sig, fold=True)
    for key in ("verification_header", "injected_header"):
        header = ev.get(key)
        if isinstance(header, str) and header:
            return _header_present(header)
    return None


def replay_request(finding: Finding) -> ProbeRequest | str:
    """The request that reproduces ``finding``, rebuilt from its stored transaction —
    or a short reason string when it cannot be rebuilt faithfully."""
    tx = finding.transaction
    if tx is None:
        return "no proving transaction"
    if tx.request_body is not None:
        if REDACTED in tx.request_body:
            return "request body was redacted at capture"
        headers = {
            k: v for k, v in tx.request_headers.items() if k.lower() == "content-type"
        }
        return ProbeRequest(tx.method, tx.url, headers=headers, content=tx.request_body)
    if (finding.location or "").lower() in _URL_CARRIED or tx.method.upper() == "GET":
        return ProbeRequest(tx.method, tx.url)
    return "proving request body was not captured"


async def reverify(
    findings: Iterable[Finding],
    prober: Prober,
    *,
    max_replays: int = DEFAULT_MAX_REPLAYS,
) -> list[Finding]:
    """Replay each HIGH/CRITICAL, marker-proven finding once and set ``verified`` to
    whether the marker is still present.

    Returns a new list in the original order. Findings that are out of band, below
    the band, marker-less, or not faithfully replayable pass through unchanged (the
    last group annotated with ``evidence["reverify_skipped"]``). Stops replaying
    after ``max_replays`` requests; the remainder pass through untouched.
    """
    out: list[Finding] = []
    replays = 0
    for finding in findings:
        if finding.severity not in _BANDS or finding.transaction is None:
            out.append(finding)
            continue
        proof = proof_for(finding)
        if proof is None or replays >= max_replays:
            out.append(finding)
            continue
        request = replay_request(finding)
        if isinstance(request, str):
            out.append(_annotate(finding, reverify_skipped=request))
            continue
        replays += 1
        result = await prober.send(request)
        if not result.ok or result.transaction is None:
            out.append(_annotate(finding, reverify_error=result.error or "no response"))
            continue
        refused_by = not_application(result.transaction)
        if refused_by is not None:
            # The rate limiter, CDN, bot challenge or WAF answered the replay, not the
            # application. That is no verdict either way: marking the finding
            # "not reproduced" would demote a real High because the target was busy.
            out.append(_annotate(
                finding,
                reverify_error=f"replay answered by {refused_by.value}, not the application "
                f"(HTTP {result.transaction.status_code})",
            ))
            continue
        confirmed = bool(proof(result.transaction))
        out.append(
            replace(
                _annotate(finding, reverified=confirmed),
                verified=confirmed,
                # A fresh proving transaction is better evidence than a stale one;
                # a failed replay keeps the original so the reviewer sees what the
                # check saw.
                transaction=result.transaction if confirmed else finding.transaction,
            )
        )
    return out


def _annotate(finding: Finding, **extra: object) -> Finding:
    return replace(finding, evidence={**finding.evidence, **extra})

