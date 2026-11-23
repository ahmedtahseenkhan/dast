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


#: The model behind the endpoint: what a serialiser can return.
_USER_MODEL = ("name", "email", "role", "is_admin", "verified")


class _EchoBinder:
    """Models an ORM endpoint. ``bind_all`` binds every body field the model has
    (privileged ones included) and serialises the created object, so the response
    holds model fields only: the mass-assignment smell. Otherwise only the allow-listed
    name and email are bound. ``echo`` returns the request body verbatim, model or not."""

    def __init__(self, bind_all: bool, echo: bool = False) -> None:
        self._bind_all = bind_all
        self._echo = echo

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        body = json.loads(probe.content) if probe.content else dict(probe.data)
        if self._echo:
            out = body
        elif self._bind_all:
            out = {k: v for k, v in body.items() if k in _USER_MODEL}
        else:
            out = {"name": body.get("name"), "email": body.get("email")}
        tx = HttpTransaction(probe.method, probe.url, 200, {"content-type": "application/json"},
                             json.dumps(out), 1.0)
        return ProbeResult(probe, tx)


async def test_mass_assignment_detected_when_privileged_field_bound() -> None:
    findings = await MassAssignmentCheck().run([_json_input()], [], _EchoBinder(bind_all=True))
    assert findings and findings[0].check_id == "mass-assignment"


async def test_no_mass_assignment_when_fields_allowlisted() -> None:
    findings = await MassAssignmentCheck().run([_json_input()], [], _EchoBinder(bind_all=False))
    assert findings == []


async def test_an_endpoint_that_echoes_its_request_is_not_mass_assignment() -> None:
    """It returns a field no model has as readily as `role`: the request echoed back,
    which says nothing about what was bound."""
    findings = await MassAssignmentCheck().run(
        [_json_input()], [], _EchoBinder(bind_all=False, echo=True))
    assert findings == []


async def test_a_validation_error_quoting_the_field_is_not_mass_assignment() -> None:
    class _Rejects:
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            body = json.loads(probe.content) if probe.content else dict(probe.data)
            extra = sorted(set(body) - {"name", "email"})
            tx = HttpTransaction(probe.method, probe.url, 422,
                                 {"content-type": "application/json"},
                                 json.dumps({"error": f"unexpected fields {extra}",
                                             "got": body}), 1.0)
            return ProbeResult(probe, tx)

    assert await MassAssignmentCheck().run([_json_input()], [], _Rejects()) == []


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


# The check compares the token across two independent sessions, so it is driven by a
# fresh-session prober. ``_CsrfServer`` mints a token per request, so passing it there
# models two fresh sessions; rotate=False returns the same token to both (global/static),
# rotate=True returns a different one each (correct per-session).
async def test_static_csrf_token_flagged() -> None:
    server = _CsrfServer(rotate=False)
    findings = await CsrfTokenStrengthCheck(fresh_prober=server).scan(
        "https://app.example.com/", ["https://app.example.com/form"], server
    )
    assert findings and findings[0].check_id == "static-csrf-token"


async def test_rotating_csrf_token_ok() -> None:
    server = _CsrfServer(rotate=True)
    findings = await CsrfTokenStrengthCheck(fresh_prober=server).scan(
        "https://app.example.com/", ["https://app.example.com/form"], server
    )
    assert findings == []


async def test_per_session_token_not_flagged_without_fresh_prober() -> None:
    # The shaheenom.com false positive (11 Medium): with only the scan's own session
    # the check cannot tell a per-session token (same within the session, by design)
    # from a global one, so it reports nothing.
    server = _CsrfServer(rotate=False)
    findings = await CsrfTokenStrengthCheck().scan(
        "https://app.example.com/", ["https://app.example.com/form"], server
    )
    assert findings == []


# ------------------------------------------- a rate limit keyed on X-Forwarded-For
class _Limiter:
    """Allows 5 requests per client, then 429. ``keyed_on_header``: the client is the
    first X-Forwarded-For value when one is sent (the contracts API's mistake);
    otherwise the connection. ``expires_after``: the window resets after that many
    requests in total."""

    def __init__(self, keyed_on_header: bool, expires_after: int | None = None) -> None:
        self.keyed_on_header, self.expires_after = keyed_on_header, expires_after
        self.counts: dict[str, int] = {}
        self.total = 0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self.total += 1
        if self.expires_after and self.total > self.expires_after:
            self.counts.clear()
            self.expires_after = None
        xff = probe.headers.get("X-Forwarded-For", "")
        client = xff.split(",")[0].strip() if (self.keyed_on_header and xff) else "peer"
        self.counts[client] = self.counts.get(client, 0) + 1
        status = 429 if self.counts[client] > 5 else 200
        return ProbeResult(probe, HttpTransaction("GET", probe.url, status, {}, "ok", 1.0))


async def test_a_limit_any_client_resets_with_x_forwarded_for_is_reported() -> None:
    from detection.checks.rate_limit import ApiRateLimitCheck

    url = "https://api.example.com/v1/contracts"
    (f,) = await ApiRateLimitCheck().scan("https://api.example.com/", [url],
                                          _Limiter(keyed_on_header=True))
    assert f.title == "Rate limit bypassed with a client-supplied X-Forwarded-For"
    assert str(f.severity) == "medium" and f.verified is True
    assert all(s == 200 for s in f.evidence["spoofed_statuses"])


async def test_a_limit_keyed_on_the_connection_holds() -> None:
    from detection.checks.rate_limit import ApiRateLimitCheck

    url = "https://api.example.com/v1/contracts"
    assert await ApiRateLimitCheck().scan("https://api.example.com/", [url],
                                          _Limiter(keyed_on_header=False)) == []
    # A window that simply expires while the spoofed requests go out is not a bypass:
    # the control afterwards is not throttled.
    assert await ApiRateLimitCheck().scan("https://api.example.com/", [url],
                                          _Limiter(keyed_on_header=False,
                                                   expires_after=8)) == []
