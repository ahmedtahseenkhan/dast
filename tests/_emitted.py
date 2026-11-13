"""What the scanner can put on a finding, read from the source.

Mapping tables (compliance controls, STRIDE, executive categories) are only right if
they cover every CWE and finding id the code can emit. Hard-coding that set in a test
lets it drift exactly as the tables did: CWE-284 and CWE-269 were emitted by the
access-control checks and mapped to no control, so compliance printed "A01 Broken
Access Control: No issues observed" beside an authorization bypass. These functions
read the literals instead, so a new check or CWE that is not mapped fails a test.
"""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
#: Where web findings are built: the checks, recon, the scanner's own probes, and the
#: scan assembly in api/state.py. The mobile analyser is left out: its findings are
#: reported against MASVS, not the web tables these tests guard.
_SOURCES = ("detection", "recon", "scanner")
#: Any quoted CWE: checks pass it as cwe="…", positionally to a local helper (the CSP
#: check's emit()), or from a lookup table (security-headers' cookie CWEs).
_CWE = re.compile(r'"(CWE-\d+)"')
_ID = re.compile(r'\bcheck_id\s*=\s*"([a-z0-9-]+)"')
#: The CSP check passes its finding ids to a local emit().
_EMIT = re.compile(r'\bemit\(\s*"([a-z0-9-]+)"')
#: Ids built from a template rather than written out.
_TEMPLATED_IDS = frozenset({
    "missing-sri-script", "missing-sri-stylesheet",
    "email-spf-missing", "email-spf-weak", "email-dmarc-missing", "email-dmarc-weak",
})


def _files() -> list[Path]:
    files = [p for d in _SOURCES for p in (_ROOT / d).rglob("*.py")]
    return [*files, _ROOT / "api" / "state.py"]


def emitted_cwes() -> set[str]:
    cwes: set[str] = set()
    for p in _files():
        cwes |= set(_CWE.findall(p.read_text()))
    return cwes


def emitted_ids() -> set[str]:
    ids: set[str] = set(_TEMPLATED_IDS)
    for p in _files():
        text = p.read_text()
        ids |= set(_ID.findall(text)) | set(_EMIT.findall(text))
    return ids
