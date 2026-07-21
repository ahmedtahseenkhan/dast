"""End-to-end: import an OpenAPI spec and scan a mock API through the CLI."""

from __future__ import annotations

import json

import httpx
import respx

from cli.main import main

HTML = {"content-type": "text/html"}
SPEC = {
    "openapi": "3.0.0",
    "servers": [{"url": "https://api.example.com"}],
    "paths": {
        "/users": {
            "get": {
                "parameters": [{"name": "search", "in": "query", "schema": {"type": "string"}}]
            }
        }
    },
}


def _handler(request: httpx.Request) -> httpx.Response:
    search = request.url.params.get("search", "")
    # Unbalanced quote → SQL error (balanced quote clears it) — a real error-based SQLi.
    if search.count("'") % 2 == 1:
        return httpx.Response(200, text="You have an error in your SQL syntax", headers=HTML)
    return httpx.Response(200, text="<html>results</html>", headers=HTML)


def test_api_scan_from_openapi_finds_sqli(tmp_path) -> None:  # type: ignore[no-untyped-def]
    spec_file = tmp_path / "spec.json"
    spec_file.write_text(json.dumps(SPEC))
    out = tmp_path / "report.json"

    with respx.mock:
        respx.route(host="api.example.com", path="/users").mock(side_effect=_handler)
        code = main([
            "https://api.example.com/", "--authorized-by", "tester@corp",
            "--openapi", str(spec_file), "--fail-on", "high",
            "--json", str(out), "--quiet",
        ])

    assert code == 1  # SQLi (High) found on the spec-imported `search` param
    report = json.loads(out.read_text())
    assert any(f["cwe"] == "CWE-89" and f["param"] == "search" for f in report["findings"])
