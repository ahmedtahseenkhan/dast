"""Static-header authentication ingestion — helpers, engine plumbing, CLI parsing."""

from __future__ import annotations

import base64

import httpx
import respx

from scanner.http_engine import GuardedHttpEngine, basic_auth_header, bearer_auth_header
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule


# ----------------------------------------------------------------- helpers
def test_basic_auth_header_encodes_credentials() -> None:
    value = basic_auth_header("admin", "s3cret")
    assert value.startswith("Basic ")
    assert base64.b64decode(value.split()[1]).decode() == "admin:s3cret"


def test_bearer_header_strips_existing_prefix() -> None:
    assert bearer_auth_header("abc123") == "Bearer abc123"
    assert bearer_auth_header("Bearer abc123") == "Bearer abc123"  # not doubled


# --------------------------------------------------- engine applies headers
def _scope() -> ScopeManager:
    m = ScopeManager(
        ScopeConfig(rules=(ScopeRule(host="api.example.com", schemes=frozenset({"https"})),)),
        audit=AuditLog(),
    )
    m.authorize("api.example.com", authorized_by="t")
    return m


@respx.mock
async def test_engine_sends_static_auth_header() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(request.headers)
        return httpx.Response(200, text="ok")

    respx.get("https://api.example.com/data").mock(side_effect=handler)
    headers = {"Authorization": bearer_auth_header("tok-xyz"), "X-API-Key": "k-123"}
    async with GuardedHttpEngine(_scope(), headers=headers) as engine:
        await engine.get("https://api.example.com/data")

    assert seen.get("authorization") == "Bearer tok-xyz"
    assert seen.get("x-api-key") == "k-123"


# ----------------------------------------------------------- CLI parsing
def test_cli_builds_auth_headers() -> None:
    from types import SimpleNamespace

    from cli.main import _auth_headers_from_opts

    opts = SimpleNamespace(bearer="tok", basic=None, auth_header=["X-API-Key: abc"])
    headers = _auth_headers_from_opts(opts)
    assert headers["Authorization"] == "Bearer tok"
    assert headers["X-API-Key"] == "abc"


def test_cli_basic_auth_parsing() -> None:
    from types import SimpleNamespace

    from cli.main import _auth_headers_from_opts

    opts = SimpleNamespace(bearer=None, basic="user:pass", auth_header=[])
    headers = _auth_headers_from_opts(opts)
    assert base64.b64decode(headers["Authorization"].split()[1]).decode() == "user:pass"


def test_cli_malformed_auth_header_rejected() -> None:
    from types import SimpleNamespace

    import pytest

    from cli.main import _auth_headers_from_opts

    opts = SimpleNamespace(bearer=None, basic=None, auth_header=["no-colon-here"])
    with pytest.raises(ValueError, match="Name: Value"):
        _auth_headers_from_opts(opts)


def test_create_scan_stores_auth_headers() -> None:
    from api.state import AppState

    st = AppState(audit_path=None)
    rec = st.create_scan("https://api.example.com/", auth_headers={"X-API-Key": "abc"})
    assert rec.auth_headers == {"X-API-Key": "abc"}
    # Empty dict normalises to None (no header override).
    rec2 = st.create_scan("https://api.example.com/", auth_headers={})
    assert rec2.auth_headers is None
