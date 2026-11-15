"""Secrets in the application's own links are found in a real scan.

secret-in-url read the URL it fetched, and the passive pass fetches every page by its
canonical endpoint, without the query string, so the query branch never ran
(checks-config-passive-recon.md). The crawler keeps each query parameter, with the
value the app's link carried, as an input; SecretInLinkCheck reads those.
"""

from __future__ import annotations

from detection.checks import SecretInLinkCheck, SecretInUrlCheck
from detection.orchestrator import LocalDetectionEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

URL = "https://app.example.com/account"


def _q(name: str, value: str, url: str = URL) -> InjectableInput:
    return InjectableInput(url=url, method="GET", location=InputLocation.QUERY, name=name,
                           example_value=value)


class _Pages:
    """Answers every page; records what was fetched."""

    def __init__(self) -> None:
        self.fetched: list[str] = []

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self.fetched.append(probe.url)
        return ProbeResult(probe, HttpTransaction("GET", probe.url, 200,
                                                  {"content-type": "text/html"},
                                                  "<html>ok</html>", 5.0))


async def test_a_session_id_in_a_link_is_reported_with_its_value_masked() -> None:
    (f,) = await SecretInLinkCheck().run([_q("sessionid", "9f8e7d6c5b4a")], [], None)  # type: ignore[arg-type]
    assert (f.check_id, f.title, f.param) == ("secret-in-url",
                                              "URL contains a session identifier", "sessionid")
    assert f.evidence["value_sample"] == "9f8…" and "9f8e7d6c5b4a" not in str(f.evidence)


async def test_ordinary_or_empty_parameters_are_not() -> None:
    inputs = [_q("q", "shoes"), _q("page", "2"), _q("token", ""),
              InjectableInput(url=URL, method="POST", location=InputLocation.BODY,
                              name="password", example_value="x")]
    assert await SecretInLinkCheck().run(inputs, [], None) == []  # type: ignore[arg-type]


async def test_a_scan_finds_it_though_pages_are_fetched_without_their_query() -> None:
    pages = _Pages()
    engine = LocalDetectionEngine(active_checks=[], passive_checks=[SecretInUrlCheck()],
                                  flow_checks=[SecretInLinkCheck()])
    findings = await engine.run(pages, [_q("password", "hunter22")], [URL])
    assert pages.fetched == [URL]  # the passive pass never saw "?password=…"
    assert [(f.check_id, f.param) for f in findings] == [("secret-in-url", "password")]
