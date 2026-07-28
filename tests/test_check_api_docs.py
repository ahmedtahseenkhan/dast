"""Exposed API spec / docs SiteCheck."""

from __future__ import annotations

from urllib.parse import urlsplit

from detection.checks import ApiDocsExposureCheck
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult


class _Server:
    def __init__(self, files: dict[str, str]) -> None:
        self._files = files

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        path = urlsplit(probe.url).path.lstrip("/")
        if path in self._files:
            tx = HttpTransaction("GET", probe.url, 200, {}, self._files[path], 1.0)
        else:
            tx = HttpTransaction("GET", probe.url, 404, {}, "nope", 1.0)
        return ProbeResult(probe, tx)


async def _run(files: dict) -> list:
    return await ApiDocsExposureCheck().scan("https://api.example.com/", [], _Server(files))


async def test_openapi_spec_detected() -> None:
    findings = await _run({"openapi.json": '{"openapi":"3.0.1","paths":{}}'})
    assert findings and findings[0].check_id == "api-docs-exposure"
    assert "specification" in findings[0].title


async def test_swagger2_spec_detected() -> None:
    findings = await _run({"v2/api-docs": '{"swagger":"2.0","info":{}}'})
    assert any("specification" in f.title for f in findings)


async def test_swagger_ui_detected() -> None:
    findings = await _run({"swagger-ui.html": "<html><div id='swagger-ui'>Swagger UI</div>"})
    assert any("documentation UI" in f.title for f in findings)


async def test_generic_json_not_flagged() -> None:
    # A 200 JSON page that is not a spec must not trip the signature.
    assert await _run({"openapi.json": '{"result":"ok","data":[]}'}) == []
