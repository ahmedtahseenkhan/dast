"""Remote File Inclusion (out-of-band) check."""

from __future__ import annotations

from detection.checks import RemoteFileInclusionCheck
from oast import InMemoryCollaborator
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeResult, merge_query

BASE = "http://collab.test/oast"


def _inp() -> InjectableInput:
    return InjectableInput(
        url="https://app.example.com/page",
        method="GET",
        location=InputLocation.QUERY,
        name="file",
        example_value="home",
    )


class _IncludeServer:
    """Simulates an include() on user input that fetches a remote URL — records a
    callback against the collaborator whenever the injected value is our OOB URL."""

    def __init__(self, collab: InMemoryCollaborator, vulnerable: bool) -> None:
        self._collab = collab
        self._vulnerable = vulnerable

    async def send(self, probe) -> ProbeResult:  # type: ignore[no-untyped-def]
        url = merge_query(probe.url, probe.params)
        value = probe.params.get("file", "")
        if self._vulnerable and value.startswith(BASE + "/"):
            token = value[len(BASE) + 1:].split("/")[0].split("?")[0]
            self._collab.record(token, method="GET", remote_addr="203.0.113.9")
        tx = HttpTransaction("GET", url, 200, {}, "page", 1.0)
        return ProbeResult(probe, tx)


async def test_rfi_detected_via_callback() -> None:
    collab = InMemoryCollaborator(BASE)
    findings = await RemoteFileInclusionCheck(collab, poll_delay=0.0).run(
        _inp(), _IncludeServer(collab, vulnerable=True)
    )
    assert findings and findings[0].check_id == "remote-file-inclusion"
    assert findings[0].severity == "critical"


async def test_no_rfi_when_not_fetched() -> None:
    collab = InMemoryCollaborator(BASE)
    findings = await RemoteFileInclusionCheck(collab, poll_delay=0.0).run(
        _inp(), _IncludeServer(collab, vulnerable=False)
    )
    assert findings == []
