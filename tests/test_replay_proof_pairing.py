"""A finding's replay proof must be the one its saved request produces.

UNION SQL injection and CRLF injection each prove twice, with a fresh token or header
name per probe, and save the *verification* request as the finding's transaction. Both
used to store only the *detection* probe's token, so replaying the saved request — which
carries the other token — could never show it: every real finding of either kind came
back "did not reproduce", and the evidence gate held it at Medium with that note.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

from detection import reverify
from detection.checks import CrlfInjectionCheck, SqlInjectionCheck
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeResult, merge_query

INP = InjectableInput(
    url="https://app.example.com/item", method="GET", location=InputLocation.QUERY,
    name="id", example_value="1",
)

_CONCAT = re.compile(r"'([^']+)'\|\|'([^']+)'")
_RUNNABLE = re.compile(r"UNION\s+SELECT\b")


def _sent(probe) -> tuple[str, str]:  # type: ignore[no-untyped-def]
    """The URL the request went to and the ``id`` value in it — a replay carries the
    value in the URL it rebuilds, a probe in its params."""
    url = merge_query(probe.url, probe.params)
    return url, dict(parse_qsl(urlsplit(url).query, keep_blank_values=True)).get("id", "")


class _Database:
    async def send(self, probe) -> ProbeResult:  # type: ignore[no-untyped-def]
        url, value = _sent(probe)
        m = _CONCAT.search(value) if _RUNNABLE.search(value) else None
        body = f"<td>{m.group(1)}{m.group(2)}</td>" if m else "<p>item</p>"
        return ProbeResult(probe, HttpTransaction(
            "GET", url, 200, {"content-type": "text/html"}, body, 20.0))


class _HeaderSplitter:
    async def send(self, probe) -> ProbeResult:  # type: ignore[no-untyped-def]
        url, value = _sent(probe)
        headers = {"content-type": "text/html"}
        for line in value.split("\r\n")[1:]:
            name, sep, rest = line.partition(":")
            if sep and name.strip():
                headers[name.strip().lower()] = rest.strip()
        return ProbeResult(probe, HttpTransaction("GET", url, 200, headers, "ok", 20.0))


async def test_a_union_finding_reproduces_when_its_saved_request_is_replayed() -> None:
    server = _Database()
    (f,) = await SqlInjectionCheck().run(INP, server)
    assert f.evidence["verification_proof"] in f.transaction.text
    assert f.evidence["surfaced_token"] not in f.transaction.text  # the detection token
    (replayed,) = await reverify([f], server)
    assert replayed.evidence["reverified"] is True and replayed.verified


async def test_a_crlf_finding_reproduces_when_its_saved_request_is_replayed() -> None:
    server = _HeaderSplitter()
    (f,) = await CrlfInjectionCheck().run(INP, server)
    assert f.evidence["verification_header"] in f.transaction.response_headers
    assert f.evidence["injected_header"] not in f.transaction.response_headers
    (replayed,) = await reverify([f], server)
    assert replayed.evidence["reverified"] is True and replayed.verified
