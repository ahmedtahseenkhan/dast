"""The API check policy: what an API scan stops doing, and what only it does.

Dropping a check is a decision to not look for something, so the two properties that
matter are that the drops are confined to constructs an API cannot have, and that
nothing is dropped from an ordinary web scan.
"""

from __future__ import annotations

from detection.checks.api_server_error import ApiServerErrorCheck
from detection.orchestrator import build_default_engine
from scanner.transport import HttpTransaction


def _ids(engine) -> set[str]:  # type: ignore[no-untyped-def]
    return {
        c.check_id
        for c in [
            *engine.active_checks, *engine.passive_checks,
            *engine.site_checks, *engine.flow_checks,
        ]
    }


def test_an_api_scan_drops_only_html_constructs() -> None:
    dropped = _ids(build_default_engine()) - _ids(build_default_engine(site_type="api"))
    assert dropped == {
        "dom-xss", "sensitive-data-in-client-storage", "postmessage-no-origin-validation",
        "stored-xss", "missing-csrf-token", "static-csrf-token", "missing-sri",
        "csp-weak-directive", "html-comment-disclosure", "flash-content-present",
        "aspx-cookieless-xss", "file-upload",
    }


def test_injection_and_access_control_survive_an_api_scan() -> None:
    """The point of the API profile is to stop looking for forms, not to stop looking
    for vulnerabilities. Anything that can hit a JSON endpoint must still run."""
    api = _ids(build_default_engine(site_type="api"))
    for check_id in (
        "sql-injection", "nosql-injection", "command-injection", "path-traversal",
        "ssti", "reflected-xss", "mass-assignment", "idor-bola", "authorization-bypass",
        "jwt-weakness", "excessive-data-exposure", "graphql-introspection",
        "api-docs-exposure", "security-headers", "sensitive-file-exposure",
    ):
        assert check_id in api, f"{check_id} must still run against an API"


def test_a_web_scan_is_unchanged_by_the_api_work() -> None:
    """Adding API checks must not alter what an existing web scan reports. Every one
    of these needs a definition to mean anything; run on a crawl they would either
    re-report ordinary pages or probe paths that mean nothing on a website."""
    web = _ids(build_default_engine())
    for api_only in (
        "api-server-error", "api-auth-not-enforced",
        "api-read-only-field-writable", "api-version-sibling-reachable",
    ):
        assert api_only not in web, api_only


def test_the_profile_axes_compose() -> None:
    light_api = _ids(build_default_engine(profile="light", site_type="api"))
    light_web = _ids(build_default_engine(profile="light"))
    # Light keeps only the cheap allowlist; the API axis then removes HTML-only ones.
    assert "sql-injection" not in light_api      # light drops active injection
    assert "dom-xss" not in light_api            # api drops browser checks
    assert "security-headers" in light_api       # cheap passive survives both
    # api-server-error is free (it reads a response already fetched), so light keeps
    # it — but only on the API axis that makes it meaningful.
    assert "api-server-error" in light_api
    assert "api-server-error" not in light_web
    # The probing API checks are not in the light allowlist: light means non-intrusive.
    assert "api-read-only-field-writable" not in light_api


def _tx(status: int, method: str = "GET") -> HttpTransaction:
    return HttpTransaction(
        method=method, url="https://api.example.com/orders", status_code=status,
        response_headers={"content-type": "application/json"},
        text='{"detail":"internal error"}', elapsed_ms=12.0,
        request_headers={}, request_body=None,
    )


def test_server_error_on_a_documented_request_is_reported() -> None:
    findings = ApiServerErrorCheck().inspect(_tx(500))
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "api-server-error" and f.cwe == "CWE-388"
    assert f.verified is True
    # The coverage consequence is the point: say it, don't leave it implied.
    assert "not evidence that it is secure" in f.evidence["note"]


def test_a_healthy_or_client_error_response_is_quiet() -> None:
    assert ApiServerErrorCheck().inspect(_tx(200)) == []
    assert ApiServerErrorCheck().inspect(_tx(404)) == []
    assert ApiServerErrorCheck().inspect(_tx(401)) == []


def test_not_implemented_is_a_capability_statement_not_a_crash() -> None:
    """501 and 505 are the server declining a method or HTTP version. Reporting them
    as unhandled failures would flag every API that does not implement PATCH."""
    assert ApiServerErrorCheck().inspect(_tx(501)) == []
    assert ApiServerErrorCheck().inspect(_tx(505)) == []
    assert len(ApiServerErrorCheck().inspect(_tx(503))) == 1
