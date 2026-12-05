"""Flow check: IDOR / Broken Object Level Authorization (CWE-639 / OWASP API1).

Authorization bugs can't be judged from one identity — you need two. This check runs
only when the scan is given **other authenticated identities** (personas, or the older
single second identity; detection/identities.py). For each input that looks like an
object reference, it asks:

  * **A** (primary session) requests the object with its own id → substantive 200.
  * **B** (each other identity) requests the *same* id → if B gets the same object, B
    is reading A's data across the authorization boundary.
  * **control**: B requests an implausible id → must come back *different*. This
    rules out public/un-scoped endpoints (where everyone sees the same thing for any
    id) — those are not IDOR and are suppressed.

Only when B sees A's specific object but *not* a random one do we report BOLA. One
finding per input names every identity that could read the object.
"""

from __future__ import annotations

import re
from difflib import SequenceMatcher

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..cvss import BROKEN_ACCESS_CONTROL
from ..engine import Finding, Severity
from ..identities import LOWER, SECOND_IDENTITY, Identity, joined
from ..responder import all_application
from ..signed_in import refusal_in_page
from .base import FlowCheck

_ID_NAMES = {
    "id", "uid", "user", "user_id", "userid", "account", "account_id", "acct",
    "doc", "docid", "document", "file", "fileid", "order", "order_id", "pid",
    "item", "itemid", "record", "rid", "profile", "key", "ref",
}
_SAME = 0.95
_DIFFERENT = 0.90
_MIN_BODY = 64  # ignore trivially-short responses (errors, redirects)
_MAX_INPUTS = 40

_REMEDIATION = (
    "Enforce object-level authorization on every request: verify the authenticated "
    "user owns (or may access) the referenced object server-side, for every id, on "
    "every endpoint. Prefer unguessable identifiers as defense in depth, not as the "
    "control."
)


def _norm(body: str, value: str) -> str:
    return re.sub(r"\s+", " ", body.replace(value, "")).strip()[:20000]


def _ratio(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
#: A valid v4 UUID that will not exist, for the control request. Fixed rather than
#: random so a finding's evidence is reproducible.
_ABSENT_UUID = "df1a0c3e-9b6d-4f21-8a77-0c5e2b4d9a11"


def _is_id_name(name: str) -> bool:
    """Whether a field name denotes an object reference.

    The fixed list below covers the bare names; this also accepts the ``*_id`` /
    ``*-id`` / ``*Id`` suffix, which is how almost every real identifier is spelled
    (``customer_id``, ``workspaceId``) and which a fixed list can never keep up with.
    Matched on the suffix boundary, so ``uuid``, ``valid`` and ``android`` — words
    that merely end in the letters — are not mistaken for references.
    """
    lowered = name.lower()
    if lowered in _ID_NAMES:
        return True
    if lowered.endswith(("_id", "-id")):
        return True
    # camelCase: a capital I directly before a final "d", with something before it.
    return len(name) > 2 and name.endswith("Id") and name[-3].islower()


def _leaf_name(name: str) -> str:
    """The field's own name, for a JSON pointer as well as a plain parameter:
    ``/order/customer_id`` is a reference to a customer, and reading only the whole
    pointer would miss every nested identifier in a body."""
    return name.rsplit("/", 1)[-1].lower()


def _looks_like_object_ref(inp: InjectableInput) -> bool:
    """Whether this input names an object we can ask a second identity for.

    **Path parameters are the canonical case** — ``GET /orders/{id}`` is the shape
    every OWASP API1 example takes — and they were previously excluded outright, so
    spec-derived APIs had their most likely BOLA surface untested. Only a path input
    that came from a definition is accepted: the importer templated it, so the
    segment is known to be a parameter rather than a guess about which part of a
    crawled URL happened to look like an identifier.
    """
    if inp.location == InputLocation.PATH:
        return bool(inp.operation)
    if inp.location not in {
        InputLocation.QUERY, InputLocation.BODY, InputLocation.JSON_POINTER
    }:
        return False
    value = inp.example_value or ""
    return value.isdigit() or _is_id_name(_leaf_name(inp.name))


def _alt_value(value: str) -> str:
    """An identifier of the *same shape* that should belong to nobody.

    Shape matters: the control request exists to prove the endpoint does not simply
    return the same thing for any id. Handing a validating API ``<uuid>-nonexistent``
    gets a 422 about the format, the control "differs" for a reason that has nothing
    to do with authorization, and the check reports a finding it has not established.
    """
    if value.isdigit():
        return str(int(value) + 90000001)
    if _UUID_RE.match(value):
        # In the vanishingly unlikely case the real id *is* our absent one, use a
        # different constant so the control is still a different object.
        if value.lower() == _ABSENT_UUID:
            return _ABSENT_UUID.replace("df1a", "ae2b")
        return _ABSENT_UUID
    return (value or "x") + "-dast404nonexistent"


class IdorCheck(FlowCheck):
    check_id = "idor-bola"
    name = "IDOR / Broken Object Level Authorization"
    cwe = "CWE-639"
    owasp = "A01:2021 Broken Access Control"
    severity = Severity.HIGH
    cvss = BROKEN_ACCESS_CONTROL

    def __init__(
        self, secondary: Prober | None = None, anonymous: Prober | None = None,
        identities: list[Identity] | None = None,
    ) -> None:
        # Every other identity, each asked for the primary's objects. ``secondary`` is
        # the older single one, the "second identity".
        self._others = list(identities or [])
        if secondary is not None and not self._others:
            self._others = [Identity(SECOND_IDENTITY, LOWER, secondary)]
        # A caller with no credentials at all. An object an anonymous visitor reads
        # just as the owner does is public — a catalogue entry, an article, a shared
        # document — and two identities reading it alike is the design, not a missing
        # authorization (benchmark case ``precision-idor-public-catalogue``).
        self._anonymous = anonymous
        #: Object references this check asked the other identities for in its last run,
        #: or None before it ran: zero says the scan had none to test (coverage notes).
        self.objects_tested: int | None = None

    async def run(
        self, inputs: list[InjectableInput], endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        if not self._others:
            return []
        self.objects_tested = 0
        findings: list[Finding] = []
        seen: set[tuple[str, str, str, str]] = set()
        for inp in inputs:
            if not _looks_like_object_ref(inp) or inp.key in seen:
                continue
            seen.add(inp.key)
            if len(seen) > _MAX_INPUTS:
                break
            self.objects_tested += 1
            finding = await self._probe(inp, prober)
            if finding is not None:
                findings.append(finding)
        return findings

    async def _probe(self, inp: InjectableInput, primary: Prober) -> Finding | None:
        value = inp.example_value or "1"
        a = await primary.send(mutate(inp, value))
        if not a.ok or a.transaction is None or a.transaction.status_code != 200:
            return None
        a_body = a.transaction.text
        if len(a_body) < _MIN_BODY or refusal_in_page(a.transaction):
            # A 200 that refuses in words ("You don't have permission …") holds no
            # object for anyone else to read.
            return None
        a_norm = _norm(a_body, value)
        alt = _alt_value(value)

        readers: list[tuple[Identity, float, float]] = []
        for other in self._others:
            read = await self._reads(other.prober, inp, value, alt, a, a_norm)
            if read is not None:
                readers.append((other, *read))
        if not readers:
            return None

        anonymous_note = "not tested (no credential-free caller)"
        if self._anonymous is not None:
            anon = await self._anonymous.send(mutate(inp, value))
            if anon.ok and anon.transaction is not None and all_application(anon.transaction):
                tx = anon.transaction
                if (tx.status_code == 200 and refusal_in_page(tx) is None
                        and _ratio(a_norm, _norm(tx.text, value)) >= _SAME):
                    return None  # anyone may read this object: public, not IDOR
                anonymous_note = f"refused or different (HTTP {tx.status_code})"

        _, a_vs_b, b_vs_control = readers[0]
        labels = [r[0].label for r in readers]
        return Finding(
            check_id=self.check_id,
            title=f"IDOR / BOLA — {joined(labels)} read another user's object",
            severity=Severity.HIGH,
            confidence=0.75,
            cwe=self.cwe,
            target_url=inp.url,
            param=inp.name,
            location=str(inp.location),
            method=(inp.method or "GET").upper(),
            owasp=self.owasp,
            evidence={
                "object_id": value,
                "similarity_A_vs_B": a_vs_b,
                "similarity_B_vs_control": b_vs_control,
                "control_id": alt,
                "anonymous_caller": anonymous_note,
                "identities": [{"label": r[0].label, "level": r[0].level} for r in readers],
                "identities_tested": len(self._others),
                "note": f"Another identity ({joined(labels)}) retrieved the same object as "
                "the scan's own account, but a random id returned a different page — "
                "object-level authorization is missing.",
            },
            remediation=_REMEDIATION,
            verified=True,
        )

    @staticmethod
    async def _reads(other: Prober, inp: InjectableInput, value: str, alt: str,
                     a, a_norm: str) -> tuple[float, float] | None:  # type: ignore[no-untyped-def]
        """(A-vs-B, B-vs-control similarity) when ``other`` reads A's object and not a
        random one; None when it was refused or the endpoint is not object-scoped."""
        b = await other.send(mutate(inp, value))
        if not b.ok or b.transaction is None or b.transaction.status_code != 200:
            return None
        if refusal_in_page(b.transaction):
            # Alike because both were turned away in words, not because B got A's object.
            return None
        b_norm = _norm(b.transaction.text, value)
        if _ratio(a_norm, b_norm) < _SAME:
            return None  # B did not get A's object → properly authorized
        # Control: B on an implausible id must look different, else the endpoint is
        # not object-scoped (public) and this isn't IDOR.
        ctrl = await other.send(mutate(inp, alt))
        if not ctrl.ok or ctrl.transaction is None:
            return None
        # Three responses are compared; the application must have answered all three.
        # A 429 on the control "differs" from B's page and read as "the id is
        # object-scoped", and a challenge page served to both A and B read as "B got
        # A's object".
        if not all_application(a.transaction, b.transaction, ctrl.transaction):
            return None
        ctrl_norm = _norm(ctrl.transaction.text, alt)
        if _ratio(b_norm, ctrl_norm) >= _DIFFERENT:
            return None  # random id returns the same page → public, not IDOR
        return round(_ratio(a_norm, b_norm), 3), round(_ratio(b_norm, ctrl_norm), 3)
