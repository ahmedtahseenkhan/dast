"""OOB SQLi, XXE (in-band + OOB), GraphQL introspection, known-CVE components."""

from __future__ import annotations

import re

import pytest

from detection.checks import (
    GraphqlIntrospectionCheck,
    KnownComponentsCheck,
    OobSqlInjectionCheck,
    XxeCheck,
)
from detection.payloads.sqli import oob_payloads
from oast import InMemoryCollaborator
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeResult

BASE = "http://collab.test/oast"


def _tx(url="https://app/x", text="ok", status=200, headers=None):
    return HttpTransaction("POST", url, status, {k.lower(): v for k, v in (headers or {}).items()},
                           text, 1.0)


def _probe_value(probe) -> str:
    if probe.params:
        return next(iter(probe.params.values()), "")
    if probe.data:
        return next(iter(probe.data.values()), "")
    return probe.content or ""


# --------------------------------------------------------------------- OOB SQLi
class _OobDb:
    """A DB that executes the payload (Oracle UTL_HTTP style): it evaluates the SQL
    string concatenation ``'…/' || 'token'`` and fetches the assembled URL."""

    def __init__(self, collab: InMemoryCollaborator) -> None:
        self._c = collab

    async def send(self, probe) -> ProbeResult:
        # SQL evaluates TRIM('x') to 'x', then `||` joins adjacent string literals; the
        # assembled URL only exists after this step. A database executing the payload
        # does it; the raw value does not.
        evaluated = re.sub(r"TRIM\('([^']*)'\)", r"'\1'", _probe_value(probe))
        assembled = re.sub(r"'\s*\|\|\s*'", "", evaluated)
        m = re.search(re.escape(BASE) + r"/(\w+)", assembled)
        if m:
            self._c.record(m.group(1), remote_addr="203.0.113.9")
        return ProbeResult(probe, _tx())


class _UrlScraper:
    """A server-side URL fetcher (SSRF): it lifts a contiguous URL out of the value
    and fetches it, never executing the SQL. The token is only reachable by SQL
    concatenation, so the scraper hits the base with no token — no SQLi callback."""

    def __init__(self, collab: InMemoryCollaborator) -> None:
        self._c = collab

    async def send(self, probe) -> ProbeResult:
        m = re.search(r"http://\S+", _probe_value(probe))
        if m:
            fetched = m.group(0)
            tok = re.search(re.escape(BASE) + r"/(\w+)", fetched)
            if tok:
                self._c.record(tok.group(1), remote_addr="203.0.113.9")
        return ProbeResult(probe, _tx())


async def test_oob_sqli_detected_via_callback() -> None:
    collab = InMemoryCollaborator(BASE)
    inp = InjectableInput(url="https://app/item", method="GET",
                          location=InputLocation.QUERY, name="id", example_value="1")
    findings = await OobSqlInjectionCheck(collab, poll_delay=0).run(inp, _OobDb(collab))
    assert findings and findings[0].check_id == "sql-injection-oob"
    assert findings[0].severity == "critical"
    # The claim no longer asserts the database engine specifically — a callback
    # cannot tell the engine from a SQL-adjacent component.
    assert "database" not in findings[0].title.lower()


async def test_a_url_fetcher_is_not_read_as_blind_sqli() -> None:
    # The audit's ambiguity: an SSRF sink that fetches a URL found in the parameter
    # would, with the old whole-URL payload, call back and be minted as CRITICAL
    # SQLi. The concatenated token defeats that — the scraper never gets the token.
    collab = InMemoryCollaborator(BASE)
    inp = InjectableInput(url="https://app/item", method="GET",
                          location=InputLocation.QUERY, name="id", example_value="1")
    findings = await OobSqlInjectionCheck(collab, poll_delay=0).run(inp, _UrlScraper(collab))
    assert findings == []


class _StrippingUrlFetcher:
    """A server-side fetcher that first runs the value through a sanitiser dropping
    quotes, pipes, spaces and backticks (``keep_parens`` False: brackets too), then
    fetches the first URL left in it. Never executes SQL."""

    def __init__(self, collab: InMemoryCollaborator, keep_parens: bool) -> None:
        self._c, self._drop = collab, r"['|` ]" if keep_parens else r"['|` ()]"

    async def send(self, probe) -> ProbeResult:
        cleaned = re.sub(self._drop, "", _probe_value(probe))
        m = re.search(r"http://[^\s\"'<>()]+", cleaned)
        if m:
            tok = re.search(re.escape(BASE) + r"/([^/?#]+)", m.group(0))
            if tok:
                self._c.record(tok.group(1), remote_addr="203.0.113.9")
        return ProbeResult(probe, _tx())


@pytest.mark.parametrize("keep_parens", [True, False], ids=["keeps-brackets", "drops-brackets"])
async def test_a_fetcher_that_strips_punctuation_is_not_read_as_blind_sqli(
    keep_parens: bool,
) -> None:
    # The class the in-band UNION check fell into (precision suite, 2026-12-06): a
    # sanitiser that drops the quotes and ``||`` between '{base}/' and '{token}' joins
    # the callback URL itself. With the token inside TRIM(), the letters stay between.
    collab = InMemoryCollaborator(BASE)
    inp = InjectableInput(url="https://app/item", method="GET",
                          location=InputLocation.QUERY, name="id", example_value="1")
    fetcher = _StrippingUrlFetcher(collab, keep_parens)
    assert await OobSqlInjectionCheck(collab, poll_delay=0).run(inp, fetcher) == []


@pytest.mark.parametrize("drop", [r"['|]", r"['| ]", r"['|` ]", r"['|` ()]", r"[^\w:/.\-]"])
def test_no_oob_sql_payload_becomes_the_callback_url_when_punctuation_is_stripped(
    drop: str,
) -> None:
    # Property of every payload, not one sanitiser: whatever punctuation a filter
    # drops, the token never ends up as the path segment straight after the base.
    token = "c0ffee00c0ffee00"
    callback = re.compile(re.escape(BASE) + "/" + token + r"(?!\w)")
    for payload in oob_payloads(BASE, token, "collab.test"):
        assert callback.search(re.sub(drop, "", payload)) is None, payload


async def test_oob_sqli_quiet_without_callback() -> None:
    collab = InMemoryCollaborator(BASE)
    inp = InjectableInput(url="https://app/item", method="GET",
                          location=InputLocation.QUERY, name="id")

    class _Safe:
        async def send(self, probe):
            return ProbeResult(probe, _tx())

    assert await OobSqlInjectionCheck(collab, poll_delay=0).run(inp, _Safe()) == []


# -------------------------------------------------------------------------- XXE
POST_INPUT = InjectableInput(url="https://app/import", method="POST",
                             location=InputLocation.BODY, name="doc")


class _XxeInband:
    async def send(self, probe) -> ProbeResult:
        if probe.content and "file:///etc/passwd" in probe.content:
            return ProbeResult(probe, _tx(text="root:x:0:0:root:/root:/bin/bash"))
        return ProbeResult(probe, _tx())


class _XxeOob:
    def __init__(self, collab: InMemoryCollaborator) -> None:
        self._c = collab

    async def send(self, probe) -> ProbeResult:
        m = re.search(re.escape(BASE) + r"/(\w+)", probe.content or "")
        if m:
            self._c.record(m.group(1))
        return ProbeResult(probe, _tx())  # no in-band reflection


async def test_xxe_inband_file_read() -> None:
    findings = await XxeCheck().run([POST_INPUT], [], _XxeInband())
    assert findings and findings[0].check_id == "xxe"
    assert "file" in findings[0].evidence["technique"]


async def test_xxe_out_of_band() -> None:
    collab = InMemoryCollaborator(BASE)
    findings = await XxeCheck(collab, poll_delay=0).run([POST_INPUT], [], _XxeOob(collab))
    assert findings and "out-of-band" in findings[0].evidence["technique"]


async def test_xxe_quiet_on_safe_parser() -> None:
    class _Safe:
        async def send(self, probe):
            return ProbeResult(probe, _tx(text="<root>ok</root>"))

    assert await XxeCheck().run([POST_INPUT], [], _Safe()) == []


# ------------------------------------------------------------------- GraphQL
class _GqlServer:
    def __init__(self, *, introspection: bool) -> None:
        self._on = introspection

    async def send(self, probe) -> ProbeResult:
        if probe.url.endswith("/graphql") and self._on:
            body = '{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"}]}}}'
            return ProbeResult(probe, _tx(url=probe.url, text=body))
        return ProbeResult(probe, _tx(url=probe.url, text="not found", status=404))


async def test_graphql_introspection_detected() -> None:
    findings = await GraphqlIntrospectionCheck().scan(
        "https://app/", [], _GqlServer(introspection=True)
    )
    assert findings and findings[0].check_id == "graphql-introspection"


async def test_graphql_introspection_disabled_quiet() -> None:
    findings = await GraphqlIntrospectionCheck().scan(
        "https://app/", [], _GqlServer(introspection=False)
    )
    assert findings == []


# ---------------------------------------------------------------- known CVEs
def _passive_tx(headers=None, text=""):
    return HttpTransaction("GET", "https://app/", 200,
                           {k.lower(): v for k, v in (headers or {}).items()}, text, 1.0)


def test_known_vulnerable_apache_flagged() -> None:
    findings = KnownComponentsCheck().inspect(
        _passive_tx(headers={"Server": "Apache/2.4.49"})
    )
    assert findings and findings[0].severity == "critical"
    # One finding per component carrying its CVE list (not one finding per CVE).
    evidence = findings[0].evidence
    assert evidence["product"] == "Apache httpd" and evidence["version"] == "2.4.49"
    assert "CVE-2021-41773" in evidence["critical_and_high"]  # the 2.4.49 path-traversal RCE
    assert evidence["cve_count"] >= 1


def test_known_vulnerable_jquery_flagged() -> None:
    findings = KnownComponentsCheck().inspect(
        _passive_tx(text='<script src="/js/jquery-1.8.3.min.js"></script>')
    )
    assert findings and findings[0].evidence["product"] == "jQuery"


def test_patched_version_drops_the_cves_fixed_in_it() -> None:
    """Asserted as a *relationship*, not against a hardcoded 'current' version — new
    CVEs ship constantly, so 'version X is clean' rots the moment the feed refreshes."""
    check = KnownComponentsCheck()
    vulnerable = check.inspect(_passive_tx(headers={"Server": "Apache/2.4.49"}))
    patched = check.inspect(_passive_tx(headers={"Server": "Apache/2.4.62"}))
    assert vulnerable[0].evidence["cve_count"] > patched[0].evidence["cve_count"]
    # The CVE fixed in 2.4.50 must not be reported against a much later release.
    assert "CVE-2021-41773" not in patched[0].evidence.get("critical_and_high", [])


def test_fully_patched_component_is_not_flagged() -> None:
    # jQuery 3.7.x carries no known advisories in the feed.
    findings = KnownComponentsCheck().inspect(
        _passive_tx(text='<script src="/js/jquery-3.7.1.min.js"></script>')
    )
    assert [f for f in findings if f.evidence.get("product") == "jQuery"] == []
