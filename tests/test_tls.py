"""TLS handling: the scanner tolerates untrusted certs (so it can scan test/staging
targets that use self-signed certs) but *reports* the weak cert as a finding."""

from __future__ import annotations

import httpx
import respx

from api.state import AppState
from detection.engine import Severity
from scanner.http_engine import GuardedHttpEngine
from scanner.scope import ScopeConfig, ScopeRule


def test_engine_defaults_to_no_tls_verification(manager) -> None:  # type: ignore[no-untyped-def]
    """A scanner must reach targets with self-signed/expired certs, so verification
    is OFF by default — but still available for callers that want it on."""
    default = GuardedHttpEngine(manager)
    assert default._client._transport._pool._ssl_context.verify_mode.name == "CERT_NONE"
    strict = GuardedHttpEngine(manager, verify_tls=True)
    assert strict._client._transport._pool._ssl_context.verify_mode.name == "CERT_REQUIRED"


def _state_scoped_to_example() -> AppState:
    st = AppState(audit_path=None)
    st.set_scope_config(
        ScopeConfig(rules=(ScopeRule(host="example.com", schemes=frozenset({"https"})),))
    )
    st.scope.authorize("example.com", authorized_by="tester@corp")
    return st


@respx.mock
async def test_tls_finding_flags_self_signed() -> None:
    st = _state_scoped_to_example()
    respx.get(host="example.com", path="/").mock(
        side_effect=httpx.ConnectError(
            "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate"
        )
    )
    finding = await st._tls_finding("https://example.com/")
    assert finding is not None
    assert finding.severity is Severity.LOW
    assert finding.check_id == "tls-untrusted-certificate"
    assert finding.cwe == "CWE-295"
    assert "self-signed" in finding.evidence["reason"]


@respx.mock
async def test_tls_finding_classifies_expiry() -> None:
    st = _state_scoped_to_example()
    respx.get(host="example.com", path="/").mock(
        side_effect=httpx.ConnectError(
            "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: certificate has expired"
        )
    )
    finding = await st._tls_finding("https://example.com/")
    assert finding is not None and "expired" in finding.evidence["reason"]


@respx.mock
async def test_tls_finding_none_when_cert_valid() -> None:
    st = _state_scoped_to_example()
    respx.get(host="example.com", path="/").mock(return_value=httpx.Response(200))
    assert await st._tls_finding("https://example.com/") is None


@respx.mock
async def test_tls_finding_ignores_plain_connect_error() -> None:
    """A non-TLS reachability error is NOT a cert finding — the crawl reports that."""
    st = _state_scoped_to_example()
    respx.get(host="example.com", path="/").mock(
        side_effect=httpx.ConnectError("Connection refused")
    )
    assert await st._tls_finding("https://example.com/") is None


async def test_tls_finding_skips_plain_http() -> None:
    st = _state_scoped_to_example()
    assert await st._tls_finding("http://example.com/") is None
