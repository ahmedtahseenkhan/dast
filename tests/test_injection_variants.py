"""NoSQL, XPath, LDAP, and CRLF injection checks (fake-prober, with FP controls)."""

from __future__ import annotations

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
