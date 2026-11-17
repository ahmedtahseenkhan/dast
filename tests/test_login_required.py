"""CVSS Privileges Required from evidence: is a login needed to reach the finding?

app.nexusline.io's API answers 401 without a session, yet the authenticated scan
scored its findings PR:N (LDAP injection at 8.2 on endpoints a visitor cannot reach;
the GRC review of 2026-11-16). After an authenticated scan each finding's request is
sent once more without credentials, and the score follows the answer.
"""

from __future__ import annotations

import httpx
import pytest
import respx

from api.state import AppState
from detection import cvss
from detection.cvss import PrivilegesRequired
from detection.engine import Finding, Severity
from detection.login_required import mark_login_required, needs_login
from scanner.scope import ScopeConfig, ScopeRule
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

API = "https://app.example.com/api/v1/audit"


def _finding(url: str = API + "?entity_id=x", *, check_id: str = "sql-injection",
             severity: Severity = Severity.CRITICAL, metrics=cvss.FULL_COMPROMISE,
             body: str = '{"items": []}', status: int = 200) -> Finding:
    return Finding(
        check_id=check_id, title=check_id, severity=severity, confidence=0.9,
        cwe="CWE-89", owasp="A03:2021 Injection", target_url=url.split("?")[0],
        param="entity_id", location="query", method="GET", cvss=metrics,
        transaction=HttpTransaction("GET", url, status, {"content-type": "application/json"},
                                    body, 1.0),
    )


class _Anonymous:
    """The application without a session: 401 on the API, the page served elsewhere."""

    def __init__(self) -> None:
        self.sent: list[ProbeRequest] = []

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self.sent.append(probe)
        if "/api/" in probe.url:
            tx = HttpTransaction("GET", probe.url, 401, {"content-type": "application/json"},
                                 '{"detail":"Not authenticated"}', 1.0)
        else:
            tx = HttpTransaction("GET", probe.url, 200, {"content-type": "text/html"},
                                 "<html>home</html>", 1.0)
        return ProbeResult(probe, tx)


def test_what_counts_as_an_auth_challenge() -> None:
    assert needs_login(401, {}, "")
    assert needs_login(403, {}, "")
    assert needs_login(302, {"Location": "/login?next=/a"}, "")
    assert needs_login(200, {}, '<form><input type="password" name="p"></form>')
    # A finding on the login page itself: the form was there signed in too.
    form = '<input type=password name=p>'
    assert not needs_login(200, {}, form, signed_in_body=form)
    assert not needs_login(200, {}, "<html>home</html>")
    assert not needs_login(302, {"Location": "/home"}, "")


async def test_a_finding_behind_the_login_is_scored_with_privileges() -> None:
    anon = _Anonymous()
    critical = _finding()
    high = _finding(API + "?asset_id=y", check_id="ldap-injection", severity=Severity.HIGH,
                    metrics=cvss.INJECTION_DATA_ACCESS)
    public = _finding("https://app.example.com/?q=1", check_id="reflected-xss",
                      severity=Severity.HIGH, metrics=cvss.REFLECTED_XSS)
    out = await mark_login_required([critical, high, public], anon)

    # 9.8 needs a login: 8.8, so the severity follows it into the High band.
    assert out[0].cvss.privileges_required == PrivilegesRequired.LOW
    assert out[0].cvss_vector.startswith("CVSS:3.1/AV:N/AC:L/PR:L/")
    assert out[0].cvss_score == 8.8 and str(out[0].severity) == "high"
    assert out[0].evidence["login_required"] is True
    assert "401" in out[0].evidence["login_check"]
    # 8.2 → 7.1 stays High.
    assert out[1].cvss.privileges_required == PrivilegesRequired.LOW
    assert str(out[1].severity) == "high" and out[1].cvss_score < 8.2
    # Served without a login: the score stands, and the evidence says why.
    assert out[2].cvss == public.cvss and out[2].evidence["login_required"] is False
    # One request per endpoint: the two API findings share a path, the page is another.
    assert len(anon.sent) == 2


async def test_what_is_not_replayed() -> None:
    anon = _Anonymous()
    no_tx = Finding(check_id="tls-configuration", title="TLS", severity=Severity.MEDIUM,
                    confidence=0.9, cwe="CWE-327", owasp="", target_url="https://app.example.com",
                    cvss=cvss.INFO_DISCLOSURE)
    already = _finding(metrics=cvss.BROKEN_ACCESS_CONTROL, check_id="idor-bola",
                       severity=Severity.HIGH)
    note = _finding(check_id="security-txt-missing", severity=Severity.INFO,
                    metrics=cvss.NO_IMPACT)
    out = await mark_login_required([no_tx, already, note], anon)
    assert out == [no_tx, already, note] and anon.sent == []


async def test_an_unclear_answer_leaves_the_score_alone() -> None:
    class _Waf:
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            return ProbeResult(probe, HttpTransaction(
                "GET", probe.url, 429, {"retry-after": "30"}, "slow down", 1.0))

    f = _finding()
    assert await mark_login_required([f], _Waf()) == [f]


# ------------------------------------------------------------ wired into the scan
def _state() -> AppState:
    state = AppState(audit_path=None)
    state.scope.set_config(
        ScopeConfig(rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),))
    )
    state.scope.authorize("app.example.com", authorized_by="tester@corp")
    return state


@respx.mock
async def test_the_replay_goes_out_without_the_session() -> None:
    route = respx.get(host="app.example.com", path="/api/v1/audit").mock(
        side_effect=lambda r: httpx.Response(
            200 if "session=" in r.headers.get("cookie", "") else 401,
            json={"detail": "Not authenticated"},
        )
    )
    state = _state()
    record = state.create_scan("https://app.example.com/", auth_cookies={"session": "s3cret"})
    out = await state._mark_login_required(record, [_finding()])
    assert out[0].evidence["login_required"] is True
    assert "cookie" not in route.calls.last.request.headers


@pytest.mark.parametrize("signed_in", [True, False])
async def test_the_scan_checks_only_when_it_signed_in(
    monkeypatch: pytest.MonkeyPatch, signed_in: bool
) -> None:
    import api.state as state_mod

    calls: list[int] = []

    async def spy(findings, anonymous):  # type: ignore[no-untyped-def]
        calls.append(len(findings))
        return findings

    monkeypatch.setattr(state_mod, "mark_login_required", spy)
    with respx.mock:
        respx.get(host="app.example.com", path="/").mock(return_value=httpx.Response(
            200, text="<html><body>home</body></html>", headers={"content-type": "text/html"}))
        respx.route(host="app.example.com").mock(return_value=httpx.Response(404))
        state = _state()
        record = state.create_scan(
            "https://app.example.com/", max_pages=1,
            **({"auth_cookies": {"session": "s3cret"}} if signed_in else {}),
        )
        await state.run_scan(record)
    assert record.status == "completed"
    # A scan finds the missing headers on any page, so there is something to check.
    assert bool(calls) is signed_in
