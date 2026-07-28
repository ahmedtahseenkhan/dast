"""HTTP Parameter Pollution behavioural detection."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from detection.checks import HttpParameterPollutionCheck
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeResult


def _inp() -> InjectableInput:
    return InjectableInput(
        url="https://app.example.com/search",
        method="GET",
        location=InputLocation.QUERY,
        name="q",
        example_value="x",
    )


class _Server:
    """Renders duplicate ?q= values per a chosen policy."""

    def __init__(self, policy: str) -> None:
        self._policy = policy

    async def send(self, probe) -> ProbeResult:  # type: ignore[no-untyped-def]
        qs = parse_qs(urlsplit(probe.url).query)
        values = qs.get("q", [])
        if self._policy == "merge":
            body = f"you searched: {','.join(values)}"
        elif self._policy == "both":
            body = "first=" + (values[0] if values else "") + " second=" + \
                   (values[1] if len(values) > 1 else "")
        elif self._policy == "raw-echo":
            body = "query was " + urlsplit(probe.url).query  # echoes q=A&q=B verbatim
        else:  # last-wins, single reflection
            body = "you searched: " + (values[-1] if values else "")
        return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {}, body, 1.0))


async def test_server_merge_detected_high_confidence() -> None:
    findings = await HttpParameterPollutionCheck().run(_inp(), _Server("merge"))
    assert findings and findings[0].check_id == "http-parameter-pollution"
    assert findings[0].evidence["merged"] is True
    assert findings[0].confidence >= 0.8


async def test_both_values_consumed_detected() -> None:
    findings = await HttpParameterPollutionCheck().run(_inp(), _Server("both"))
    assert findings and findings[0].evidence["merged"] is False


async def test_raw_echo_not_flagged() -> None:
    # An app echoing the raw query string shows both markers but is not polluting.
    assert await HttpParameterPollutionCheck().run(_inp(), _Server("raw-echo")) == []


async def test_last_wins_not_flagged() -> None:
    assert await HttpParameterPollutionCheck().run(_inp(), _Server("last-wins")) == []
