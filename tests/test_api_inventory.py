"""The API versions nobody is watching, and the routes the document calls privileged.

Two OWASP risks that a scan of the *documented* surface cannot see by construction:

* **API9, inventory** — an API at ``/api/v2`` usually still serves ``/api/v1``.
  Switching clients over is easy; deleting old routes is not. The old version is the
  one that missed the last authorization fix, and nothing links to it, so no crawl
  will ever find it.
* **API5, function-level authorization** — a route's *path* often does not say it is
  administrative. ``/v2/tenants/{id}/billing`` looks ordinary; the document tags it
  ``admin``.
"""

from __future__ import annotations

import httpx
import respx

from detection.checks.api_versions import ApiVersionSiblingCheck, _candidates
from detection.checks.authorization import VerticalPrivEscCheck
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.importers import Operation
from scanner.scope import ScopeManager

BIG = '{"items":[{"id":1,"name":"a real response body of some length"}]}'


# ------------------------------------------------------------- candidates

def test_siblings_are_derived_from_the_path_we_were_given() -> None:
    """A fixed list would ask the wrong questions: a v3 API has two older versions,
    a v1 API has none."""
    v2 = [p for p, _ in _candidates("/api/v2")]
    assert "/api/v1" in v2 and "/api/v3" in v2
    assert "/api/v0" not in v2

    v3 = [p for p, _ in _candidates("/v3/")]
    assert "/v1/" in v3 and "/v2/" in v3

    # No version segment: only the unlisted prefixes make sense.
    plain = [p for p, _ in _candidates("/api")]
    assert "/api/internal" in plain and "/api/staging" in plain
    assert not any("/v" in p.rsplit("/", 1)[-1] for p in plain)


# ------------------------------------------------------------ the check

@respx.mock
async def test_a_live_previous_version_is_reported(manager: ScopeManager) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/api/v1"):
            return httpx.Response(200, text=BIG, headers={"content-type": "application/json"})
        return httpx.Response(404, text='{"detail":"not found"}')

    respx.get(host="api.example.com").mock(side_effect=respond)
    async with GuardedHttpEngine(manager) as engine:
        findings = await ApiVersionSiblingCheck().scan(
            "https://api.example.com/api/v2", [], Executor(engine))

    assert [f.evidence["path"] for f in findings] == ["/api/v1"]
    f = findings[0]
    assert f.check_id == "api-version-sibling-reachable" and f.cwe == "CWE-1059"
    # Reachability is observed; "this is really another version" is an inference.
    assert f.verified is False
    assert "missed the last authorization fix" in f.evidence["note"]


@respx.mock
async def test_a_catch_all_host_does_not_look_like_every_version(
    manager: ScopeManager,
) -> None:
    """An SPA that returns its shell for any path would otherwise be reported as
    running v1, v3, /internal and /staging simultaneously — the kind of finding that
    teaches people to ignore the check."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    shell = '<!doctype html><html><body><div id="root"></div>' + "x" * 80 + "</body></html>"
    respx.get(host="api.example.com").mock(
        return_value=httpx.Response(200, text=shell, headers={"content-type": "text/html"}))

    async with GuardedHttpEngine(manager) as engine:
        findings = await ApiVersionSiblingCheck().scan(
            "https://api.example.com/api/v2", [], Executor(engine))
    assert findings == []


@respx.mock
async def test_a_clean_host_reports_nothing(manager: ScopeManager) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.get(host="api.example.com").mock(
        return_value=httpx.Response(404, text='{"detail":"not found"}'))
    async with GuardedHttpEngine(manager) as engine:
        assert await ApiVersionSiblingCheck().scan(
            "https://api.example.com/api/v2", [], Executor(engine)) == []


@respx.mock
async def test_an_empty_stub_is_not_a_live_version(manager: ScopeManager) -> None:
    """A 200 with `{}` is a router that answers everything, not an API."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.get(host="api.example.com").mock(return_value=httpx.Response(200, text="{}"))
    async with GuardedHttpEngine(manager) as engine:
        assert await ApiVersionSiblingCheck().scan(
            "https://api.example.com/api/v2", [], Executor(engine)) == []


# ------------------------------------------------- BFLA from the document

@respx.mock
async def test_an_operation_tagged_admin_is_probed_even_when_its_path_is_plain(
    manager: ScopeManager,
) -> None:
    """The whole point: a path regex sees nothing administrative about
    /v2/tenants/{id}/billing. The team that wrote the spec said otherwise."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    billing = '{"tenant":"acme","plan":"enterprise","card_last4":"4242","mrr":"18000"}'
    route = respx.get(host="api.example.com", path="/v2/tenants/1/billing").mock(
        return_value=httpx.Response(200, text=billing,
                                    headers={"content-type": "application/json"}))

    ops = [Operation(method="GET", path="/v2/tenants/{id}/billing",
                     url="https://api.example.com/v2/tenants/1/billing", tags=("admin",))]
    async with GuardedHttpEngine(manager) as high, GuardedHttpEngine(manager) as low:
        findings = await VerticalPrivEscCheck(Executor(low), ops).run(
            [], [], Executor(high))

    assert route.called, "the tagged operation was never probed"
    assert len(findings) == 1
    assert findings[0].check_id == "vertical-privilege-escalation"


@respx.mock
async def test_an_untagged_operation_with_a_plain_path_is_left_alone(
    manager: ScopeManager,
) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")
    route = respx.get(host="api.example.com", path="/v2/catalog").mock(
        return_value=httpx.Response(200, text=BIG))
    ops = [Operation(method="GET", path="/v2/catalog",
                     url="https://api.example.com/v2/catalog", tags=("public",))]
    async with GuardedHttpEngine(manager) as high, GuardedHttpEngine(manager) as low:
        findings = await VerticalPrivEscCheck(Executor(low), ops).run([], [], Executor(high))
    assert findings == [] and not route.called


def test_privileged_tags_match_on_a_word_boundary() -> None:
    from detection.checks.authorization import _PRIVILEGED_TAG

    for tag in ("admin", "Admin", "internal", "back-office", "Operations", "staff"):
        assert _PRIVILEGED_TAG.search(tag), tag
    for tag in ("badminton", "public", "user", "administrivia"):
        assert not _PRIVILEGED_TAG.search(tag), tag
