"""Stored XSS flow check: spray inputs, sweep pages, source→sink proof."""

from __future__ import annotations

from html import escape

from detection.checks import StoredXssCheck
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeResult

COMMENT = InjectableInput(
    url="https://app/comment", method="POST", location=InputLocation.BODY, name="msg"
)
ENDPOINTS = ["https://app/board", "https://app/comment"]


def _tx(url, text):
    return HttpTransaction("GET", url, 200, {}, text, 1.0)


class _StoredApp:
    """Persists posted values and renders them unencoded on /board (vulnerable)."""

    def __init__(self, *, encode: bool) -> None:
        self._store: list[str] = []
        self._encode = encode

    async def send(self, probe) -> ProbeResult:
        if probe.data:  # a POST injection
            self._store.extend(probe.data.values())
            return ProbeResult(probe, _tx(probe.url, "saved"))
        if probe.url.endswith("/board"):
            rendered = "".join(escape(s) if self._encode else s for s in self._store)
            return ProbeResult(probe, _tx(probe.url, f"<div>{rendered}</div>"))
        return ProbeResult(probe, _tx(probe.url, "nothing here"))


async def test_stored_xss_detected_across_pages() -> None:
    findings = await StoredXssCheck().run([COMMENT], ENDPOINTS, _StoredApp(encode=False))
    assert findings and findings[0].check_id == "stored-xss"
    assert findings[0].evidence["source_input"] == "msg"
    assert findings[0].evidence["sink_url"].endswith("/board")
    assert findings[0].severity == "high"


async def test_stored_xss_not_flagged_when_output_encoded() -> None:
    findings = await StoredXssCheck().run([COMMENT], ENDPOINTS, _StoredApp(encode=True))
    assert findings == []
