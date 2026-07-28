"""A rejected token must fail the scan, not quietly complete it.

Form login fails loudly when the credentials are wrong. Static-token auth had no
equivalent: any string — a single character, an expired JWT — was accepted, the scan
got 401/403 on every request, and the report came back COMPLETED with a handful of
passive findings. That reads as "the site is clean" when it means "we never got in",
which is the worst possible failure mode for a security tool.
"""

from __future__ import annotations

import httpx
import respx

from api.state import AppState
from scanner.scope import ScopeConfig, ScopeRule

PAGE = "<html><body><a href='/search?q=x'>s</a></body></html>"


def _state() -> AppState:
    state = AppState(audit_path=None)
    state.scope.set_config(
        ScopeConfig(rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),))
    )
    state.scope.authorize("app.example.com", authorized_by="tester@corp")
    return state


def _guarded(request: httpx.Request) -> httpx.Response:
    """Serve the page only to a caller holding the real token."""
    if request.headers.get("authorization") != "Bearer good-token":
        return httpx.Response(401, text="Unauthorized")
    return httpx.Response(200, text=PAGE, headers={"content-type": "text/html"})


@respx.mock
async def test_junk_token_fails_the_scan() -> None:
    respx.route(host="app.example.com").mock(side_effect=_guarded)
    state = _state()

    record = state.create_scan(
        "https://app.example.com/", auth_headers={"Authorization": "Bearer nonsense"}
    )
    await state.run_scan(record)

    assert record.status == "failed"
    assert record.error is not None
    assert "authentication_failed" in record.error
    assert "401" in record.error  # the operator is told what the target actually said


@respx.mock
async def test_forbidden_token_fails_the_scan() -> None:
    """403 too — e.g. a host allowlist or WAF turning the scanner away."""
    respx.route(host="app.example.com").mock(
        return_value=httpx.Response(403, text="Blocked request. This host is not allowed.")
    )
    state = _state()

    record = state.create_scan(
        "https://app.example.com/", auth_headers={"Authorization": "Bearer good-token"}
    )
    await state.run_scan(record)

    assert record.status == "failed"
    assert "403" in (record.error or "")


@respx.mock
async def test_valid_token_scans_normally() -> None:
    respx.route(host="app.example.com").mock(side_effect=_guarded)
    state = _state()

    record = state.create_scan(
        "https://app.example.com/", auth_headers={"Authorization": "Bearer good-token"}
    )
    await state.run_scan(record)

    assert record.status == "completed"
    assert record.result is not None
    assert record.result["authenticated"] is True
    assert {i.name for i in record.inputs} >= {"q"}


@respx.mock
async def test_404_seed_is_not_treated_as_an_auth_failure() -> None:
    """A wrong URL is a wrong URL — don't blame the token for it."""
    respx.route(host="app.example.com").mock(
        return_value=httpx.Response(404, text="not found", headers={"content-type": "text/html"})
    )
    state = _state()

    record = state.create_scan(
        "https://app.example.com/typo", auth_headers={"Authorization": "Bearer good-token"}
    )
    await state.run_scan(record)

    assert record.status == "completed"


@respx.mock
async def test_scan_without_auth_headers_is_unaffected() -> None:
    respx.route(host="app.example.com").mock(
        return_value=httpx.Response(200, text=PAGE, headers={"content-type": "text/html"})
    )
    state = _state()

    record = state.create_scan("https://app.example.com/")
    await state.run_scan(record)

    assert record.status == "completed"
    assert record.result is not None
    assert record.result["authenticated"] is None  # no auth attempted, none claimed
