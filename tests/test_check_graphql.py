"""GraphQL posture check — introspection, field suggestions, query batching."""

from __future__ import annotations

from detection.checks import GraphqlInjectionCheck, GraphqlIntrospectionCheck
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult


def _tx(url: str, text: str, status: int = 200) -> HttpTransaction:
    return HttpTransaction("POST", url, status, {}, text, 1.0)


class _GqlServer:
    """Configurable GraphQL endpoint at /graphql; everything else 404s."""

    def __init__(self, *, introspection=False, suggestions=False, batching=False) -> None:
        self._introspection = introspection
        self._suggestions = suggestions
        self._batching = batching

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if not probe.url.endswith("/graphql"):
            return ProbeResult(probe, _tx(probe.url, "not found", 404))
        content = probe.content or ""
        return ProbeResult(probe, _tx(probe.url, self._respond(content)))

    def _respond(self, content: str) -> str:
        if content.startswith("["):  # batch array
            return '[{"data":{}},{"data":{}}]' if self._batching \
                else '{"errors":[{"message":"batching not supported"}]}'
        if "__schema" in content:
            schema = '{"data":{"__schema":{"queryType":{"name":"Query"},"types":[]}}}'
            return schema if self._introspection \
                else '{"errors":[{"message":"introspection is disabled"}]}'
        if "__typenam}" in content:  # the deliberate typo
            msg = "Cannot query field __typenam. Did you mean __typename?" if self._suggestions \
                else "Cannot query field __typenam."
            return f'{{"errors":[{{"message":"{msg}"}}]}}'
        return '{"data":{"__typename":"Query"}}'  # endpoint-probe response


async def _run(**kw):
    return await GraphqlIntrospectionCheck().scan("https://app/", [], _GqlServer(**kw))


async def test_introspection_detected() -> None:
    findings = await _run(introspection=True)
    assert any(f.check_id == "graphql-introspection" for f in findings)


async def test_field_suggestions_detected() -> None:
    findings = await _run(suggestions=True)
    f = next(f for f in findings if f.check_id == "graphql-field-suggestion")
    assert f.cwe == "CWE-200" and f.severity.value == "low"


async def test_batching_detected() -> None:
    findings = await _run(batching=True)
    f = next(f for f in findings if f.check_id == "graphql-batching")
    assert f.cwe == "CWE-770" and f.severity.value == "medium"


async def test_all_three_can_fire_together() -> None:
    findings = await _run(introspection=True, suggestions=True, batching=True)
    ids = {f.check_id for f in findings}
    assert ids == {"graphql-introspection", "graphql-field-suggestion", "graphql-batching"}


async def test_hardened_graphql_endpoint_is_quiet() -> None:
    # Endpoint exists but everything is locked down → no findings.
    assert await _run() == []


async def test_no_graphql_endpoint_is_quiet() -> None:
    class _NoGql:
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            return ProbeResult(probe, _tx(probe.url, "not found", 404))

    assert await GraphqlIntrospectionCheck().scan("https://app/", [], _NoGql()) == []


# ----------------------------------------------------------- GraphQL injection
class _GqlInjectionServer:
    """A /graphql endpoint whose 'user(id: …)' resolver concatenates the argument
    into a SQL query (when ``vulnerable``), so a stray quote raises a DB error."""

    def __init__(self, *, vulnerable: bool = True) -> None:
        self._vulnerable = vulnerable

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if not probe.url.endswith("/graphql"):
            return ProbeResult(probe, _tx(probe.url, "not found", 404))
        content = probe.content or ""
        if "dast1'" in content and self._vulnerable:
            body = '{"errors":[{"message":"You have an error in your SQL syntax near \\"\'\\""}]}'
        elif "dast1" in content:
            body = '{"data":{"user":null}}'  # benign value → clean response
        else:
            body = '{"data":{"__typename":"Query"}}'  # endpoint probe
        return ProbeResult(probe, _tx(probe.url, body))


async def _run_injection(**kw):
    return await GraphqlInjectionCheck().scan("https://app/", [], _GqlInjectionServer(**kw))


async def test_graphql_injection_detected() -> None:
    findings = await _run_injection(vulnerable=True)
    f = next(f for f in findings if f.check_id == "graphql-injection")
    assert f.cwe == "CWE-89"
    assert f.severity.value == "high"
    assert f.verified is True
    assert f.evidence["field"] == "user"
    assert "sql syntax" in f.evidence["error_signature"].lower()


async def test_graphql_injection_quiet_when_sanitised() -> None:
    # A benign value never errors and the quote also comes back clean → no finding.
    assert await _run_injection(vulnerable=False) == []


async def test_graphql_injection_no_endpoint_is_quiet() -> None:
    class _NoGql:
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            return ProbeResult(probe, _tx(probe.url, "not found", 404))

    assert await GraphqlInjectionCheck().scan("https://app/", [], _NoGql()) == []
