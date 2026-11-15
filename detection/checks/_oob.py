"""Shared out-of-band (OAST) machinery: polling, per-probe proof nonces, and
cross-check attribution.

A callback on a unique token proves exactly one thing: *a server-side component
fetched a URL only the scanner knew*. That is server-side request forgery. Every
stronger claim — a shell ran a command, a SQL context issued the request, a remote
file was included and executed — is an extra assertion a bare callback cannot carry.

So the rule here is:

* the bare callback is attributed to the **least-assumptive sink** (SSRF);
* a check may claim a **specific sink** only when the callback carries evidence that
  the sink produced — evidence the payload engineered into the request, not merely
  the fact that *some* fetch happened;
* and one fetching behaviour at one injection point never mints more than one
  finding (``reconcile_oob``).

The collaborator already records each interaction's method, path, headers and source
address (``oast.collaborator.Interaction``); these functions read that record instead
of treating "a callback arrived" as proof of a particular sink.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from oast import Interaction

    from ..engine import Finding

#: The checks whose only positive signal is an OAST callback and which therefore
#: compete to explain one fetch. SSRF is the least-assumptive member.
OOB_FAMILY = frozenset(
    {"ssrf", "remote-file-inclusion", "command-injection-oob", "sql-injection-oob"}
)

# evidence["oob"]["proof"] — what the callback actually established.
PROOF_BARE_FETCH = "bare-fetch"  # a callback and nothing sink-specific: SSRF-class.
PROOF_SHELL_NONCE = "shell-ua-nonce"  # our fetch command's nonce arrived as the UA.
PROOF_SQL_CONCAT = "sql-concat"  # the URL existed only after SQL string assembly.

_DECISIVE = frozenset({PROOF_SHELL_NONCE, PROOF_SQL_CONCAT})

#: Prefix on a per-probe nonce so a shell tool's ``-A``/``-U`` value can never be
#: mistaken for an ordinary User-Agent a client or library would send.
_NONCE_PREFIX = "OOBPROOF"


def probe_nonce() -> str:
    """A per-probe token to plant where only the intended sink can echo it back."""
    return f"{_NONCE_PREFIX}{uuid.uuid4().hex[:16]}"


async def await_callback(oast, token: str, *, attempts: int, delay: float):  # type: ignore[no-untyped-def]
    """Poll ``token`` up to ``attempts`` times, ``delay`` apart, returning the
    interactions seen (possibly empty). One loop, shared by every OOB check."""
    for attempt in range(attempts):
        hits = oast.poll(token)
        if hits:
            return hits
        if attempt < attempts - 1:
            await asyncio.sleep(delay)
    return oast.poll(token)


class LateCallbacks:
    """Probes whose callback had not arrived when their check stopped polling.

    A check waits about half a second for its callback; a target that queues the
    fetch (a webhook worker, a PDF renderer, a slow resolver) calls back later, and
    that callback was never attributed (scan-reproducibility V20). Each OOB check
    files the probe here with how to report it, and the engine polls every pending
    token once more at the end of the scan. The token is unique to the probe, so a
    late callback is attributed exactly as an early one."""

    def __init__(self, oast) -> None:  # type: ignore[no-untyped-def]
        self._oast = oast
        self._pending: list[tuple[str, Callable[[list[Interaction]], list[Finding]]]] = []

    def defer(self, token: str,
              report: Callable[[list[Interaction]], list[Finding]]) -> None:
        self._pending.append((token, report))

    def __len__(self) -> int:
        return len(self._pending)

    def sweep(self) -> list[Finding]:
        """Poll every pending token once; report the ones that called back."""
        out: list[Finding] = []
        pending, self._pending = self._pending, []
        for token, report in pending:
            try:
                hits = self._oast.poll(token)
            except Exception:  # noqa: BLE001 — one unreadable token must not cost the rest
                continue
            if hits:
                out.extend(_late(f) for f in report(hits))
        return out


def _late(finding: Finding) -> Finding:
    from dataclasses import replace

    evidence = dict(finding.evidence or {})
    evidence["late_callback"] = True
    evidence["note"] = (str(evidence.get("note") or "") + " The callback arrived after "
                        "the check stopped waiting and was matched to this probe by its "
                        "unique token at the end of the scan.").strip()
    return replace(finding, evidence=evidence)


def _header(headers: dict[str, str], name: str) -> str:
    name = name.lower()
    for key, value in headers.items():
        if key.lower() == name:
            return value
    return ""


def shell_execution(interactions: Sequence[Interaction], nonce: str):  # type: ignore[no-untyped-def]
    """The interaction whose User-Agent carries our ``nonce``, or ``None``.

    A shell that runs ``curl -A <nonce>`` / ``wget -U <nonce>`` puts the nonce on the
    wire as the User-Agent. An application that merely extracted the URL from the
    payload and fetched it never sees the flag, so it cannot reproduce the nonce: the
    nonce is proof our *command* ran, not just that the URL was fetched."""
    for interaction in interactions:
        if nonce in _header(interaction.headers, "user-agent"):
            return interaction
    return None


def _proof(finding: Finding) -> str:
    tag = finding.evidence.get("oob") if isinstance(finding.evidence, dict) else None
    if isinstance(tag, dict):
        return str(tag.get("proof", PROOF_BARE_FETCH))
    return PROOF_BARE_FETCH


def _least_assumptive(bare: list[Finding]) -> Finding:
    """Of several bare-fetch findings for one injection point, the one that claims
    the least: SSRF ("the server fetched our URL") if present, else the most
    confident. SSRF is the honest reading of a fetch with no sink-specific proof."""
    ssrf = [f for f in bare if f.check_id == "ssrf"]
    return max(ssrf or bare, key=lambda f: f.confidence)


def reconcile_oob(findings: list[Finding]) -> list[Finding]:
    """Collapse the OOB family so one fetch is reported once.

    Findings outside :data:`OOB_FAMILY` pass through untouched. Within a single
    injection point (same target/param/location) the family is split: findings whose
    callback carried **decisive** sink evidence (a shell nonce, a SQL-concat callback)
    are each kept — they are genuinely different, proven weaknesses — while the
    remaining **bare fetches** collapse to one least-assumptive finding. That stops a
    plain URL-fetcher from minting an SSRF *and* a remote-file-inclusion for the same
    behaviour, and stops any check asserting a sink the callback never proved.
    """
    rest = [f for f in findings if f.check_id not in OOB_FAMILY]
    family = [f for f in findings if f.check_id in OOB_FAMILY]

    groups: dict[tuple[str, str, str], list[Finding]] = {}
    order: list[tuple[str, str, str]] = []
    for f in family:
        key = (f.target_url, f.param or "", f.location or "")
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)

    kept: list[Finding] = list(rest)
    for key in order:
        group = groups[key]
        kept.extend(f for f in group if _proof(f) in _DECISIVE)
        bare = [f for f in group if _proof(f) not in _DECISIVE]
        if bare:
            kept.append(_least_assumptive(bare))
    return kept


__all__ = [
    "OOB_FAMILY",
    "PROOF_BARE_FETCH",
    "PROOF_SHELL_NONCE",
    "PROOF_SQL_CONCAT",
    "await_callback",
    "probe_nonce",
    "reconcile_oob",
    "shell_execution",
]
