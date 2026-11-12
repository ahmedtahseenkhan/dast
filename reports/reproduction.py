"""Reproduction commands — how a reader confirms a finding for themselves.

A report is only persuasive if the reader can check it. This module turns the
captured proving transaction (see ``detection/evidence.py``) into a ``curl``
invocation they can paste into a terminal.

Built from the *captured* transaction, never reconstructed from the finding's
metadata. A reconstruction can drift from what the scanner actually sent — that is
precisely the defect this report layer was fixing — and a reproduction command that
does not reproduce is worse than none at all.

**Shell safety is the whole problem here.** Our payloads are, by design, command
injection strings: ``;echo DAST$((7*7))END``, backticks, ``$(curl …)``. Interpolating
those into a shell command unquoted — or inside double quotes, where ``$()`` and
backticks still expand — means the analyst who pastes our "reproduction" command
executes our injection payload against *their own machine*. Every interpolated value
therefore goes through :func:`shlex.quote`, which single-quotes and escapes embedded
single quotes, and inside single quotes the shell expands nothing at all.
"""

from __future__ import annotations

import shlex
from urllib.parse import urlsplit

from detection import Finding
from detection.evidence import CREDENTIAL_HEADERS

#: Marker that :mod:`detection.evidence` leaves in a masked value.
_REDACTION_MARKER = "[redacted]"

#: Headers curl derives or computes itself. Emitting them causes duplicates or a
#: mismatched body length.
_CURL_MANAGED = frozenset(
    {"host", "content-length", "accept-encoding", "connection", "transfer-encoding"}
)

#: What a masked credential becomes in the command. Deliberately shouty and
#: obviously invalid: the alternative is emitting ``Bearer eyJh… [redacted]``, which
#: someone pastes verbatim, gets a 401, and concludes the finding was bogus.
_PLACEHOLDER = "<PASTE_YOUR_OWN_CREDENTIAL_HERE>"


def _placeholder_for(name: str, value: str) -> str:
    """Replace a masked credential with something the reader must visibly fill in."""
    if _REDACTION_MARKER in value:
        scheme = value.split(" ", 1)[0]
        if name.lower() == "authorization" and scheme.lower() in {"bearer", "basic", "digest"}:
            return f"{scheme} {_PLACEHOLDER}"
        return _PLACEHOLDER
    return value


def curl_command(finding: Finding) -> str:
    """A pasteable ``curl`` reproducing the finding, or "" if it has no transaction.

    Blind findings prove via an out-of-band callback and have no single request to
    replay, so they get no command rather than a misleading one.
    """
    tx = finding.transaction
    if tx is None:
        return ""

    parts = [f"curl -i -s -k {shlex.quote(tx.url)}"]

    if tx.method.upper() != "GET":
        parts.append(f"-X {shlex.quote(tx.method.upper())}")

    # curl normalises ``../`` out of URL *paths* unless told otherwise, which would
    # silently defuse a path-traversal reproduction.
    if ".." in urlsplit(tx.url).path:
        parts.append("--path-as-is")

    for name, value in tx.request_headers.items():
        if name.lower() in _CURL_MANAGED:
            continue
        emitted = _placeholder_for(name, value)
        parts.append(f"-H {shlex.quote(f'{name}: {emitted}')}")

    if tx.request_body:
        parts.append(f"--data-raw {shlex.quote(tx.request_body)}")

    # One flag per line: these commands carry long payloads, and a single wrapped
    # line is unreadable in a PDF and unselectable in a browser.
    return " \\\n  ".join(parts)


def is_out_of_band(finding: Finding) -> bool:
    """True when the finding was proved by a collaborator callback rather than a
    response. Every blind check records the URL it planted (``oob_url``); the
    out-of-band-only checks are also named ``*-oob``, which covers a finding built
    without that evidence. One definition, used by every report surface."""
    if (finding.evidence or {}).get("oob_url"):
        return True
    return str(finding.check_id or "").endswith("-oob")


def reproduction_notes(finding: Finding) -> list[str]:
    """Caveats the reader needs before trusting the command above.

    Stated explicitly rather than assumed: a reader who runs the command, gets a
    different result, and does not know why will discard a real finding.
    """
    tx = finding.transaction
    if tx is None:
        if is_out_of_band(finding):
            return [
                "This finding was proved out-of-band — the evidence is a callback the "
                "target made to the scanner's collaborator, not a response it returned, "
                "so there is no single request to replay."
            ]
        return [
            "This finding was read directly from the target (its headers, DNS records, "
            "TLS handshake or the scan's coverage data), so there is no single request "
            "to replay; the recorded evidence is the observation itself."
        ]

    notes: list[str] = []
    if any(
        _REDACTION_MARKER in v
        for k, v in tx.request_headers.items()
        if k.lower() in CREDENTIAL_HEADERS
    ):
        notes.append(
            f"Credentials are masked in this report. Replace {_PLACEHOLDER} with a "
            "valid session before running the command, or it will return 401/403."
        )
    if urlsplit(tx.url).scheme == "https":
        notes.append(
            "-k skips TLS certificate verification, matching how the scan ran. Drop "
            "it if the target presents a trusted certificate."
        )
    notes.append(
        f"Expected: HTTP {tx.status_code}, with the evidence shown above present in "
        "the response."
    )
    return notes
