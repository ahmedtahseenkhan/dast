"""An endpoint the definition says needs authentication, serving anonymous callers.

The check's whole premise is that the *definition* is the oracle: we never guess
whether a 200 should have required a login, we ask the document. These tests pin both
halves of that — that a declared-protected endpoint returning data anonymously is
reported, and that the several ways of not being that case are all quiet.
"""

from __future__ import annotations

import httpx
import respx

from detection.checks.api_auth import ApiAuthNotEnforcedCheck
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.importers import Operation
from scanner.scope import ScopeManager

PROTECTED = Operation(
    method="GET", path="/orders", url="https://api.example.com/orders",
    auth=("bearerAuth",),
)
PUBLIC = Operation(
    method="GET", path="/health", url="https://api.example.com/health", auth=(),
)
ORDERS = '{"orders":[{"id":1,"customer":"alice","total":"119.00","card":"4111"}]}'


async def _run(manager: ScopeManager, operations, *, allow_destructive: bool = False):  # type: ignore[no-untyped-def]
    """Run the check with a genuinely credential-free prober, as the scan does."""
    async with GuardedHttpEngine(manager) as anon_engine, GuardedHttpEngine(manager) as engine:
        # The authenticated scan prober carries a token; the anonymous one never does.
        engine.set_default_header("Authorization", "Bearer real-token")
        check = ApiAuthNotEnforcedCheck(
            operations, Executor(anon_engine), allow_destructive=allow_destructive
        )
        return await check.run([], [], Executor(engine))


@respx.mock
async def test_declared_protected_endpoint_served_anonymously_is_reported(
    manager: ScopeManager,
) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")
    route = respx.get(host="api.example.com", path="/orders").mock(
        return_value=httpx.Response(200, text=ORDERS,
                                    headers={"content-type": "application/json"}))

    findings = await _run(manager, [PROTECTED])

    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "api-auth-not-enforced"
    assert f.cwe == "CWE-306"
    assert f.verified is True
    assert f.evidence["declared_auth"] == ["bearerAuth"]
    assert f.evidence["same_response_as_authenticated"] is True

    # The anonymous requests really carried nothing. Two anonymous probes plus one
    # authenticated one; only the last may have an Authorization header.
    sent = [c.request for c in route.calls]
    assert len(sent) == 3
    assert not any("authorization" in r.headers for r in sent[:2])
    assert not any("cookie" in r.headers for r in sent[:2])
    assert "authorization" in sent[2].headers


@respx.mock
async def test_enforced_authentication_is_not_reported(manager: ScopeManager) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.get(host="api.example.com", path="/orders").mock(
        return_value=httpx.Response(401, text='{"detail":"unauthenticated"}',
                                    headers={"content-type": "application/json"}))
    assert await _run(manager, [PROTECTED]) == []


@respx.mock
async def test_endpoint_the_definition_calls_public_is_not_probed(
    manager: ScopeManager,
) -> None:
    """An endpoint nobody claimed to protect is not a finding, however open it is."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    route = respx.get(host="api.example.com", path="/health").mock(
        return_value=httpx.Response(200, text=ORDERS))
    assert await _run(manager, [PUBLIC]) == []
    assert not route.called, "a public operation must cost no requests"


@respx.mock
async def test_an_empty_collection_is_not_exposed_data(manager: ScopeManager) -> None:
    """A correctly-scoped endpoint answers an anonymous caller with an empty list.
    Reporting that as exposed data is the false positive that would make the check
    unusable on any real API."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.get(host="api.example.com", path="/orders").mock(
        return_value=httpx.Response(200, text='{"orders":[]}',
                                    headers={"content-type": "application/json"}))
    assert await _run(manager, [PROTECTED]) == []


@respx.mock
async def test_a_single_flaky_200_does_not_report(manager: ScopeManager) -> None:
    """It must reproduce: one 200 followed by a 401 is a gateway hiccup, not a hole."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    responses = [
        httpx.Response(200, text=ORDERS, headers={"content-type": "application/json"}),
        httpx.Response(401, text='{"detail":"unauthenticated"}'),
    ]
    respx.get(host="api.example.com", path="/orders").mock(side_effect=responses)
    assert await _run(manager, [PROTECTED]) == []


@respx.mock
async def test_a_write_is_never_sent_anonymously_without_the_destructive_opt_in(
    manager: ScopeManager,
) -> None:
    """Confirming an unauthenticated DELETE means performing the DELETE. That is a
    real row on a real system, so it needs the same opt-in as login bursting."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    delete_op = Operation(method="DELETE", path="/orders/{id}",
                          url="https://api.example.com/orders/1", auth=("bearerAuth",))
    route = respx.delete(host="api.example.com", path="/orders/1").mock(
        return_value=httpx.Response(200, text=ORDERS))

    assert await _run(manager, [delete_op]) == []
    assert not route.called, "an anonymous DELETE left the scanner without the opt-in"

    findings = await _run(manager, [delete_op], allow_destructive=True)
    assert len(findings) == 1 and route.called


@respx.mock
async def test_the_check_is_inert_without_a_definition(manager: ScopeManager) -> None:
    """Every non-API scan constructs it with nothing; it must cost nothing."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    async with GuardedHttpEngine(manager) as engine:
        assert await ApiAuthNotEnforcedCheck().run([], [], Executor(engine)) == []
        assert await ApiAuthNotEnforcedCheck([PROTECTED], None).run(
            [], [], Executor(engine)
        ) == []
