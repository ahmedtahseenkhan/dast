"""NoSQL, XPath, LDAP, and CRLF injection checks (fake-prober, with FP controls)."""

from __future__ import annotations

import hashlib

from detection.checks import (
    CrlfInjectionCheck,
    LdapInjectionCheck,
    NoSqlInjectionCheck,
    XPathInjectionCheck,
)
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeResult

INP = InjectableInput(url="https://app/q", method="GET", location=InputLocation.QUERY,
                      name="q", example_value="admin")


def _v(probe) -> str:
    if probe.params:
        return next(iter(probe.params.values()), "")
    if probe.data:
        return next(iter(probe.data.values()), "")
    return ""


def _tx(text="baseline user list alice bob carol " * 4, headers=None):
    return HttpTransaction("GET", "https://app/q", 200,
                           {k.lower(): v for k, v in (headers or {}).items()}, text, 1.0)


# ------------------------------------------------------------------- error-based
class _ErrorApp:
    """Returns an engine error only when its metacharacters appear."""

    def __init__(self, trigger_substr: str, error: str) -> None:
        self._t = trigger_substr
        self._e = error

    async def send(self, probe) -> ProbeResult:
        v = _v(probe)
        if self._t in v:
            return ProbeResult(probe, _tx(text=f"Fatal: {self._e} near '{v}'"))
        return ProbeResult(probe, _tx())


async def test_nosql_error_based() -> None:
    app = _ErrorApp("{{}}", "MongoServerError: unterminated string")
    findings = await NoSqlInjectionCheck().run(INP, app)
    assert findings and findings[0].check_id == "nosql-injection"


async def test_xpath_error_based() -> None:
    app = _ErrorApp("]]", "XPathException: Invalid predicate")
    findings = await XPathInjectionCheck().run(INP, app)
    assert findings and findings[0].check_id == "xpath-injection"


async def test_ldap_error_based() -> None:
    app = _ErrorApp("*()|&'", "javax.naming.directory error")
    findings = await LdapInjectionCheck().run(INP, app)
    assert findings and findings[0].check_id == "ldap-injection"


# ------------------------------------------------------------------ boolean-based
class _BooleanApp:
    """Always-true payload → normal list; always-false → empty (vulnerable)."""

    async def send(self, probe) -> ProbeResult:
        v = _v(probe)
        false_markers = ("'1'=='2", '"a"=="b', "1'='2", '"1"="2', "1=2", "password==")
        if any(m in v for m in false_markers):
            return ProbeResult(probe, _tx(text="no results"))
        return ProbeResult(probe, _tx())  # baseline-like


async def test_nosql_boolean_based() -> None:
    findings = await NoSqlInjectionCheck().run(INP, _BooleanApp())
    assert findings and "boolean" in findings[0].evidence["technique"]


async def test_xpath_boolean_based() -> None:
    findings = await XPathInjectionCheck().run(INP, _BooleanApp())
    assert findings and "boolean" in findings[0].evidence["technique"]


# ------------------------------------------------------------- false-positive guard
class _SafeApp:
    """Escapes everything: identical response regardless of payload."""

    async def send(self, probe) -> ProbeResult:
        return ProbeResult(probe, _tx())


async def test_no_injection_on_safe_app() -> None:
    assert await NoSqlInjectionCheck().run(INP, _SafeApp()) == []
    assert await XPathInjectionCheck().run(INP, _SafeApp()) == []
    assert await LdapInjectionCheck().run(INP, _SafeApp()) == []


# -------------------------------------------------------------------------- LDAP
class _LdapFilterApp:
    """Wildcard broadens (full list); false clause empties it (vulnerable filter)."""

    async def send(self, probe) -> ProbeResult:
        v = _v(probe)
        if v.endswith("*"):
            return ProbeResult(probe, _tx(text="alice bob carol dave erin " * 5))
        if "!(dast=dast)" in v:
            return ProbeResult(probe, _tx(text="no entries"))
        return ProbeResult(probe, _tx())


async def test_ldap_filter_differential() -> None:
    findings = await LdapInjectionCheck().run(INP, _LdapFilterApp())
    assert findings and "differential" in findings[0].evidence["technique"]
    assert findings[0].evidence["statuses"] == "baseline 200, wildcard 200, false 200"


class _UuidApp:
    """FastAPI with a UUID-typed parameter, as app.nexusline.io answered (replayed
    2026-11-16): a valid id is served; anything else is a 422. The wildcard value is
    one character too long ("invalid character: found `*` at 36"), the false clause
    much longer ("invalid length: found 51"), so the two error bodies were 87% alike
    once the payloads were stripped, under the 90% cutoff, and every id parameter was
    reported as LDAP injection."""

    UUID = "df125dc3-7e92-4195-95e9-244897d934a2"

    async def send(self, probe) -> ProbeResult:
        v = _v(probe)
        if v == self.UUID:
            return ProbeResult(probe, _tx(text='{"items": [], "total": 0}'))
        error = (f"invalid character: found `{v[36]}` at 36" if len(v) == 37
                 else f"invalid length: found {len(v)}")
        # The body app.nexusline.io sent, byte for byte.
        body = ('{"detail":[{"type":"uuid_parsing","loc":["query","entity_id"],"msg":'
                f'"Input should be a valid UUID, {error}","input":"{v}",'
                f'"ctx":{{"error":"{error}"}}}}]}}')
        return ProbeResult(probe, HttpTransaction("GET", "https://app/q", 422,
                                                  {"content-type": "application/json"},
                                                  body, 1.0))


async def test_ldap_not_reported_when_both_values_are_rejected() -> None:
    inp = InjectableInput(url="https://app/q", method="GET", location=InputLocation.QUERY,
                          name="entity_id", example_value=_UuidApp.UUID)
    assert await LdapInjectionCheck().run(inp, _UuidApp()) == []


class _NonDeterministicApp:
    """shaheenom.com's balance report: the scanner input (``checkBalance``) is only
    compared to a fixed string, so every payload runs the SAME query. But the response
    changes on every call anyway — a field re-encrypted per request, and new invoices
    arriving — so any two responses diverge. The wildcard-vs-false divergence is that
    churn, not an LDAP filter, and two payloads that ran the identical query were
    reported as injection."""

    def __init__(self) -> None:
        self._n = 0

    async def send(self, probe) -> ProbeResult:
        self._n += 1
        # A fresh "encrypted" blob (dominates the body) plus a growing invoice list, so
        # even two identical requests are far apart.
        cipher = hashlib.sha256(str(self._n).encode()).hexdigest() * 4
        invoices = " ".join(f"INV-{i}" for i in range(self._n + 3))
        return ProbeResult(probe, _tx(text=f"Encrypted balance {cipher} invoices {invoices}"))


async def test_ldap_not_reported_on_a_nondeterministic_endpoint() -> None:
    # The baseline value does not reproduce (the body churns every call), so the
    # differential is noise and nothing is reported.
    assert await LdapInjectionCheck().run(INP, _NonDeterministicApp()) == []


# -------------------------------------------------------------------------- CRLF
class _CrlfApp:
    """Reflects the parameter value into a response header, splitting on CRLF."""

    async def send(self, probe) -> ProbeResult:
        v = _v(probe)
        headers = {}
        if "\r\n" in v:
            for line in v.split("\r\n")[1:]:
                if ":" in line:
                    name, _, val = line.partition(":")
                    headers[name.strip().lower()] = val.strip()
        return ProbeResult(probe, _tx(headers=headers))


async def test_crlf_injection_detected() -> None:
    findings = await CrlfInjectionCheck().run(INP, _CrlfApp())
    assert findings and findings[0].check_id == "crlf-injection"


async def test_crlf_not_flagged_when_sanitized() -> None:
    assert await CrlfInjectionCheck().run(INP, _SafeApp()) == []
