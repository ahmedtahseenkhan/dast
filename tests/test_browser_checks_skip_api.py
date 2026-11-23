"""The browser checks (DOM XSS, client storage, postMessage) render pages. The app's
own API calls are JSON a browser shows as text: rendering them tests nothing, and
each one took a probe slot (the cap) that a page could have had."""

from __future__ import annotations

from detection.checks.client_side import ClientStorageCheck, PostMessageCheck
from detection.checks.dom_xss import DomXssCheck
from scanner.crawler.dom_probe import PlaywrightDomRenderer
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule

APP = "https://app.example.com"
API_CALL = APP + "/api/v1/contracts?page=2"


class _Renderer:
    def __init__(self, not_pages: set[str]) -> None:
        self.opened: list[str] = []
        self._not_pages = not_pages

    def renders_page(self, url: str) -> bool:
        return url.split("?")[0].split("#")[0] not in self._not_pages

    async def probe(self, url: str, sentinel: str) -> bool:
        self.opened.append(url)
        return False

    async def read_storage(self, url: str) -> dict[str, str]:
        self.opened.append(url)
        return {}

    async def probe_postmessage(self, url: str, sentinel: str) -> bool:
        self.opened.append(url)
        return False


async def test_no_browser_check_opens_an_api_call() -> None:
    endpoints = [APP + "/", APP + "/#/search?q=a", API_CALL]
    inputs = [
        InjectableInput(url=API_CALL, method="GET", location=InputLocation.QUERY, name="page"),
        InjectableInput(url=APP + "/find?q=x", method="GET", location=InputLocation.QUERY,
                        name="q"),
    ]
    for check in (DomXssCheck, ClientStorageCheck, PostMessageCheck):
        renderer = _Renderer({APP + "/api/v1/contracts"})
        await check(renderer).run(inputs, endpoints, None)  # type: ignore[arg-type]
        assert renderer.opened, check.__name__
        assert not any("/api/v1/" in u for u in renderer.opened), (check.__name__, renderer.opened)


async def test_a_renderer_without_the_distinction_renders_everything() -> None:
    class Plain(_Renderer):
        renders_page = None  # type: ignore[assignment]

    renderer = Plain(set())
    await ClientStorageCheck(renderer).run([], [API_CALL], None)  # type: ignore[arg-type]
    assert renderer.opened == [APP + "/api/v1/contracts"] or renderer.opened == [API_CALL]


def test_the_real_renderer_knows_the_apps_api_calls() -> None:
    scope = ScopeManager(ScopeConfig(rules=(ScopeRule(host="app.example.com"),)),
                         audit=AuditLog())
    renderer = PlaywrightDomRenderer(scope, not_pages=[API_CALL])
    assert not renderer.renders_page(APP + "/api/v1/contracts?page=9")
    assert renderer.renders_page(APP + "/contracts")
