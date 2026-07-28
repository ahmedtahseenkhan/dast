"""Active check: confirm a serialized-object input is deserialized server-side (CWE-502).

The passive :class:`DeserializationCheck` flags a serialized blob *exposed* to the
client. This goes one step further for blobs carried in a query/body parameter (not a
cookie): it sends a **corrupted** copy and looks for a deserialization-specific error
that the baseline did not produce. A parser error that only appears when the blob is
malformed proves the server actually deserializes the value — turning "exposed
surface" into "confirmed live sink", without ever sending an exploit gadget.

Only fires when the input already carries a recognizable serialized blob, so it never
sprays deser payloads at ordinary parameters. Cookie/VIEWSTATE-carried blobs stay with
the passive check (they are not in the injectable-input set).
"""

from __future__ import annotations

import re
from urllib.parse import unquote

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..cvss import DESERIALIZATION_SURFACE
from ..engine import Finding, Severity
from .base import ActiveCheck, finding_for_input

# Recognizable serialized-object blobs (same shapes the passive check uses).
_BLOB_SIGNATURES = re.compile(
    r"rO0AB|aced0005|AAEAAAD/////|O:\d+:\"[^\"]+\":\d+:\{|gA[JKMNS][A-Za-z0-9+/=]{8,}"
)
# Deserialization-specific error markers, by runtime. Generic 500s are NOT enough.
_DESER_ERRORS = re.compile(
    r"InvalidClassException|StreamCorruptedException|OptionalDataException|"
    r"java\.io\.ObjectInputStream|invalid stream header|ClassNotFoundException|"
    r"unserialize\(\)|Error at offset \d+|__PHP_Incomplete_Class|"
    r"System\.Runtime\.Serialization|SerializationException|BinaryFormatter|"
    r"UnpicklingError|_pickle|unpickling stack underflow",
    re.IGNORECASE,
)

_REMEDIATION = (
    "Do not deserialize client-controlled data. Replace native serialization with a "
    "data-only format (JSON) and a strict schema, or sign the blob (HMAC) and verify "
    "before deserializing. Use gadget-free, allow-list deserializers."
)


def _corrupt(value: str) -> str:
    """Break the blob so a deserializer chokes: truncate the tail and append junk."""
    core = value[:-4] if len(value) > 8 else value
    return core + "ZzZz"


class ActiveDeserializationCheck(ActiveCheck):
    check_id = "insecure-deserialization-active"
    name = "Insecure deserialization (confirmed live sink)"
    cwe = "CWE-502"
    owasp = "A08:2021 Software and Data Integrity Failures"
    severity = Severity.HIGH
    cvss = DESERIALIZATION_SURFACE

    def applies_to(self, inp: InjectableInput) -> bool:
        if inp.location not in {InputLocation.QUERY, InputLocation.BODY}:
            return False
        return bool(_BLOB_SIGNATURES.search(unquote(inp.example_value or "")))

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        original = inp.example_value or ""
        base = await prober.send(mutate(inp, original))
        base_text = base.transaction.text if base.ok and base.transaction else ""
        if _DESER_ERRORS.search(base_text or ""):
            return []  # already erroring on the valid blob → can't attribute to us

        corrupted = await prober.send(mutate(inp, _corrupt(original)))
        if not corrupted.ok or corrupted.transaction is None:
            return []
        if not _DESER_ERRORS.search(corrupted.transaction.text or ""):
            return []
        marker = _DESER_ERRORS.search(corrupted.transaction.text or "")
        return [
            finding_for_input(
                self,
                inp,
                title="Insecure deserialization — server deserializes a client-supplied blob",
                confidence=0.7,
                evidence={
                    "error_marker": marker.group(0) if marker else "",
                    "note": "Corrupting the serialized value produced a deserialization "
                    "error absent from the baseline — the server deserializes this input. "
                    "A crafted gadget chain may achieve code execution; confirm manually.",
                },
                remediation=_REMEDIATION,
                transaction=corrupted.transaction,
            )
        ]
