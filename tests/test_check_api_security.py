"""Phase 3 API-security checks: mass assignment, BOPLA, rate limiting, static CSRF."""

from __future__ import annotations

import json

from detection.checks import (
    ApiRateLimitCheck,
    CsrfTokenStrengthCheck,
    ExcessiveDataExposureCheck,
    MassAssignmentCheck,
)
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult


# ------------------------------------------------------------- mass assignment
def _json_input() -> InjectableInput:
    return InjectableInput(
        url="https://api.example.com/users",
        method="POST",
        location=InputLocation.JSON_POINTER,
        name="name",
        example_value="alice",
        siblings={"email": "a@b.c"},
    )


class _EchoBinder:
    """Echoes back whatever body fields it received — models an ORM that binds the
    whole body and serialises the created object (the mass-assignment smell)."""

    def __init__(self, bind_all: bool) -> None:
        self._bind_all = bind_all

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        body = json.loads(probe.content) if probe.content else dict(probe.data)
        out = body if self._bind_all else {"name": body.get("name"), "email": body.get("email")}
        tx = HttpTransaction(probe.method, probe.url, 200, {"content-type": "application/json"},
                             json.dumps(out), 1.0)
        return ProbeResult(probe, tx)


async def test_mass_assignment_detected_when_privileged_field_bound() -> None:
    findings = await MassAssignmentCheck().run([_json_input()], [], _EchoBinder(bind_all=True))
    assert findings and findings[0].check_id == "mass-assignment"


async def test_no_mass_assignment_when_fields_allowlisted() -> None:
    findings = await MassAssignmentCheck().run([_json_input()], [], _EchoBinder(bind_all=False))
    assert findings == []


# ------------------------------------------------------------------- BOPLA
def _json_tx(payload: dict) -> HttpTransaction:
    return HttpTransaction("GET", "https://api.example.com/me", 200,
                           {"content-type": "application/json"}, json.dumps(payload), 1.0)


async def test_excessive_data_exposure_flags_password_hash() -> None:
    findings = ExcessiveDataExposureCheck().inspect(
        _json_tx({"id": 1, "name": "Bob", "password_hash": "$2b$..", "ssn": "111"})
    )
    props = set(findings[0].evidence["sensitive_properties"])
    assert findings and props >= {"password_hash", "ssn"}


async def test_excessive_data_exposure_clean_object() -> None:
    assert ExcessiveDataExposureCheck().inspect(_json_tx({"id": 1, "name": "Bob"})) == []


async def test_excessive_data_exposure_ignores_non_json() -> None:
    tx = HttpTransaction("GET", "https://api.example.com/", 200, {"content-type": "text/html"},
                         "password=secret in prose", 1.0)
    assert ExcessiveDataExposureCheck().inspect(tx) == []


# --------------------------------------------------------------- rate limiting
class _RateServer:
    def __init__(self, throttle_after: int | None) -> None:
        self._n = 0
        self._throttle_after = throttle_after

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self._n += 1
        if self._throttle_after is not None and self._n > self._throttle_after:
            tx = HttpTransaction("GET", probe.url, 429, {"retry-after": "5"}, "slow down", 1.0)
        else:
            tx = HttpTransaction("GET", probe.url, 200, {}, "ok", 1.0)
        return ProbeResult(probe, tx)


async def test_missing_rate_limit_detected() -> None:
    findings = await ApiRateLimitCheck().scan(
        "https://api.example.com/", ["https://api.example.com/data"], _RateServer(None)
    )
    assert findings and findings[0].check_id == "missing-rate-limiting"


async def test_rate_limit_present_no_finding() -> None:
    findings = await ApiRateLimitCheck().scan(
        "https://api.example.com/", ["https://api.example.com/data"], _RateServer(throttle_after=3)
    )
    assert findings == []


# --------------------------------------------------------------- static CSRF
class _CsrfServer:
    def __init__(self, rotate: bool) -> None:
        self._n = 0
        self._rotate = rotate

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self._n += 1
        token = f"tok{self._n}" if self._rotate else "static-token-abcdef"
        body = f'<form method=post><input name="csrf_token" value="{token}"></form>'
        return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {}, body, 1.0))


async def test_static_csrf_token_flagged() -> None:
    findings = await CsrfTokenStrengthCheck().scan(
        "https://app.example.com/", ["https://app.example.com/form"], _CsrfServer(rotate=False)
    )
    assert findings and findings[0].check_id == "static-csrf-token"


async def test_rotating_csrf_token_ok() -> None:
    findings = await CsrfTokenStrengthCheck().scan(
        "https://app.example.com/", ["https://app.example.com/form"], _CsrfServer(rotate=True)
    )
    assert findings == []
