"""High and Critical only for what the target demonstrated — and the analytics report.

analytics.shaheenom.com's owner checked its 46 findings. Its one Critical and all four
Highs were false, and each rested on something other than a demonstration:

* four "LDAP injection" Highs: a date parameter answered ``2026-01-01*`` with data and
  ``2026-01-01)(!(dast=dast))`` with a 500 from Postgres's date cast — a page against an
  error page, read as a filter differential;
* the Critical: ``Apache/2.4.58 (Ubuntu)`` matched to 48 upstream CVEs that Ubuntu had
  all fixed by backports;
* and 23 parameter-pollution Lows on Next.js's own ``_rsc`` cache key, whose page
  echoes the URL escaped.

Beyond the classes, one rule: a finding that still needs a manual check is rated at
most Medium (detection.provenance.gate_by_evidence).
"""

from __future__ import annotations

from urllib.parse import parse_qsl, urlsplit

from detection import Finding, Severity
from detection.checks import HttpParameterPollutionCheck, LdapInjectionCheck
from detection.checks.malformed_input import MalformedInputCheck
from detection.checks.security_headers import SecurityHeadersCheck
from detection.cvss import INJECTION_DATA_ACCESS
from detection.provenance import gate_by_evidence, needs_manual_check
from detection.scoring import band
from scanner.inputs import InjectableInput, InputLocation, framework_cache_buster
from scanner.transport import HttpTransaction, ProbeResult

API = "https://analytics.example.com/api/dashboard"
_DATA = '{"orders":[' + ",".join(f'{{"id":{i},"cod":{i * 7}}}' for i in range(40)) + "]}"
#: The app's handler: a generic message and an opaque id, different every time.
_ERROR = '{"error":"Internal error","id":"%s"}'


def _value(probe) -> str:  # type: ignore[no-untyped-def]
    return dict(parse_qsl(urlsplit(probe.url).query)).get("from", "") or next(
        iter((probe.params or {}).values()), "")


class _DateApi:
    """``from`` is cast to a date: a valid date (or one the client strips to a date)
    returns the dashboard; anything with ``)``, ``(``, ``=`` or ``'`` in it crashes the
    cast. Nothing here is a filter."""

    def __init__(self) -> None:
        self._n = 0

    async def send(self, probe) -> ProbeResult:  # type: ignore[no-untyped-def]
        self._n += 1
        value = _value(probe)
        # A null byte or an oversized value fails the cast the same way (the owner
        # reproduced both).
        if any(c in value for c in ")(='\"{}$\x00") or len(value) > 64:
            body = _ERROR % f"e{self._n:06x}"
            return ProbeResult(probe, HttpTransaction(
                "GET", probe.url, 500, {"content-type": "application/json"}, body, 1.0))
        return ProbeResult(probe, HttpTransaction(
            "GET", probe.url, 200, {"content-type": "application/json"}, _DATA, 1.0))


def _from() -> InjectableInput:
    return InjectableInput(url=API, method="GET", location=InputLocation.QUERY,
                           name="from", example_value="2026-01-01")


async def test_a_crash_on_the_false_clause_is_not_ldap_injection() -> None:
    assert await LdapInjectionCheck().run(_from(), _DateApi()) == []


# ---------------------------------------------------------------- Next.js's _rsc key
class _NextPage:
    """A Next.js page: it echoes the request URL in its HTML (``&amp;``) and in its RSC
    payload (``\\u0026``), whatever the parameters are."""

    async def send(self, probe) -> ProbeResult:  # type: ignore[no-untyped-def]
        query = urlsplit(probe.url).query
        body = (f'<link rel="canonical" href="/crm?{query.replace("&", "&amp;")}">'
                f'<script>self.__next_f.push([1,"{query.replace("&", chr(92) + "u0026")}"])'
                "</script>")
        return ProbeResult(probe, HttpTransaction(
            "GET", probe.url, 200, {"content-type": "text/html"}, body, 1.0))


async def test_an_escaped_echo_of_the_url_is_not_parameter_pollution() -> None:
    inp = InjectableInput(url="https://analytics.example.com/crm", method="GET",
                          location=InputLocation.QUERY, name="view", example_value="all")
    assert await HttpParameterPollutionCheck().run(inp, _NextPage()) == []


def test_a_framework_cache_key_is_not_an_input() -> None:
    def q(name: str, value: str) -> InjectableInput:
        return InjectableInput(url="https://a.example/crm", method="GET",
                               location=InputLocation.QUERY, name=name, example_value=value)
    assert framework_cache_buster(q("_rsc", "1kq9x"))
    assert framework_cache_buster(q("_", "1763812345678"))  # jQuery cache: false
    assert not framework_cache_buster(q("_", "next"))
    assert not framework_cache_buster(q("view", "orders"))


# ------------------------------------------------------------------------- wording
def test_a_report_only_policy_is_named_not_called_missing() -> None:
    tx = HttpTransaction("GET", "https://a.example/", 200,
                         {"content-security-policy-report-only": "default-src 'self'",
                          "content-type": "text/html"}, "<html></html>", 1.0)
    (headers,) = [f for f in SecurityHeadersCheck().inspect(tx)
                  if f.check_id == "security-headers"]
    assert ("Content-Security-Policy (only Report-Only is set: it reports, it does not "
            "block)") in headers.evidence["missing"]


async def test_a_500_without_a_stack_trace_says_so() -> None:
    (f,) = await MalformedInputCheck().run(_from(), _DateApi())
    assert "shows no stack trace" in f.evidence["note"]
    assert "Never expose stack traces" not in f.remediation


# -------------------------------------------------------------------- the evidence gate
def _finding(*, evidence: dict, verified: bool, check_id: str = "ldap-injection",
             severity: Severity = Severity.HIGH) -> Finding:
    return Finding(check_id=check_id, title="t", severity=severity, confidence=0.7,
                   cwe="CWE-90", target_url=API, param="from", location="query",
                   method="GET", evidence=evidence, cvss=INJECTION_DATA_ACCESS,
                   verified=verified)


def test_an_inferred_high_is_held_at_medium() -> None:
    lead = _finding(evidence={"technique": "filter-differential"}, verified=True)
    assert needs_manual_check(lead)
    (held,) = gate_by_evidence([lead])
    assert str(held.severity) == "medium"
    assert band(held.cvss) == "medium"  # the vector agrees with the rating
    assert held.evidence["severity_before_gate"] == "high"
    assert "a difference between the target's responses" in held.evidence["evidence_gate"]
    assert held.fingerprint == lead.fingerprint  # triage and history still attach


def test_a_demonstrated_high_keeps_its_rating() -> None:
    proven = _finding(evidence={"technique": "error-based",
                                "error_signature": "javax.naming"}, verified=True)
    assert gate_by_evidence([proven]) == [proven]


def test_a_high_that_did_not_reproduce_is_held_too() -> None:
    (held,) = gate_by_evidence([_finding(evidence={"technique": "error-based"},
                                         verified=False)])
    assert str(held.severity) == "medium"
    assert "did not reproduce" in held.evidence["evidence_gate"]


def test_lower_ratings_are_untouched() -> None:
    low = _finding(evidence={"technique": "filter-differential"}, verified=True,
                   severity=Severity.LOW)
    assert gate_by_evidence([low]) == [low]


# ------------------------------------------------- a signed session cookie is not a JWT
def test_a_starlette_session_cookie_is_not_a_jwt() -> None:
    import base64
    import json as _json

    from detection.checks.jwt_flaws import JwtFlawsCheck

    def b64(obj: dict) -> str:
        return base64.urlsafe_b64encode(_json.dumps(obj).encode()).rstrip(b"=").decode()

    # itsdangerous, as Starlette's SessionMiddleware (and Flask) sets it: the session's
    # contents, a timestamp, a signature — no "alg", because it is not JOSE.
    session = f"{b64({'user': 'alice@example.com', 'csrf': 'ZJHPEtbF'})}.aSGyQw.ilbBGHTsQ3"
    tx = HttpTransaction("GET", "http://127.0.0.1:27320/orders", 200, {}, "", 1.0,
                         request_headers={"cookie": f"session={session}"})
    assert JwtFlawsCheck().inspect(tx) == []
    # A real JWT without exp is still reported.
    jwt = f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'sub': 'alice'})}.c2lnbmF0dXJl"
    tx = HttpTransaction("GET", "http://127.0.0.1:27320/orders", 200, {}, "", 1.0,
                         request_headers={"cookie": f"session={jwt}"})
    assert [f.title for f in JwtFlawsCheck().inspect(tx)] == [
        "JWT without an expiration (exp) claim"]


# --------------------------------------------- what a clean Laravel app was reported for
def test_the_sites_own_address_is_not_an_internal_ip_disclosure() -> None:
    from detection.checks.info_disclosure import InternalIpDisclosureCheck

    page = ('<a href="http://127.0.0.1:27322/orders">Orders</a>'
            '<script>const api = "http://10.20.0.7:8080/v1";</script>')
    tx = HttpTransaction("GET", "http://127.0.0.1:27322/dashboard", 200,
                         {"content-type": "text/html",
                          "location": "http://127.0.0.1:27322/login"}, page, 1.0)
    (f,) = InternalIpDisclosureCheck().inspect(tx)
    assert f.evidence["addresses"] == ["10.20.0.7"]  # the real leak, not the site itself
    own_only = HttpTransaction("GET", "http://127.0.0.1:27322/", 200,
                               {"content-type": "text/html"},
                               '<a href="http://127.0.0.1:27322/x">x</a>', 1.0)
    assert InternalIpDisclosureCheck().inspect(own_only) == []


def test_laravels_default_font_cdn_cannot_carry_sri() -> None:
    from detection.checks.sri import SriCheck

    html = ('<link rel="stylesheet" '
            'href="https://fonts.bunny.net/css?family=figtree:400,500,600&display=swap">')
    tx = HttpTransaction("GET", "http://127.0.0.1:27322/", 200,
                         {"content-type": "text/html"}, html, 1.0)
    assert SriCheck().inspect(tx) == []


def test_a_signed_in_page_with_a_password_form_is_not_the_login_page() -> None:
    """WordPress's profile page has a "New password" form: read as the login page, a
    sign-in that worked was reported failed (precision suite, 2026-11-22)."""
    from scanner.http_engine.auth import _shows_login_form

    paths = frozenset({"/wp-login.php"})
    profile = ('<form id="your-profile" action="http://wp.example/wp-admin/profile.php" '
               'method="post"><input type="password" name="pass1"></form>')
    login = ('<form name="loginform" action="http://wp.example/wp-login.php" method="post">'
             '<input type="text" name="log"><input type="password" name="pwd"></form>')
    assert not _shows_login_form(profile, "http://wp.example/wp-admin/profile.php", paths)
    assert _shows_login_form(login, "http://wp.example/wp-login.php", paths)
    # A form with no action submits to its own page.
    bare = '<form method="post"><input type="password" name="pwd"></form>'
    assert _shows_login_form(bare, "http://wp.example/wp-login.php", paths)
    assert not _shows_login_form(bare, "http://wp.example/account/password", paths)


# ------------------------------------------------------- a NUL in a JSON request body
async def test_a_null_character_in_a_json_body_is_tried() -> None:
    """PostgreSQL's driver refuses a NUL in text, so an API that does not validate it
    answers \\u0000 in a JSON field with a 500. Only query and form fields were tried,
    and a contracts API's 500 went unreported (owner review, 2026-11-23)."""
    import json as _json

    from detection.checks.malformed_input import MalformedInputCheck
    from scanner.transport import ProbeResult as _Result

    sent: list[str] = []

    def api(validates: bool):  # type: ignore[no-untyped-def]
        class Api:
            async def send(self, probe):  # type: ignore[no-untyped-def]
                sent.append(probe.content or "")
                title = str(_json.loads(probe.content or "{}").get("title", ""))
                if "\x00" in title:
                    status = 422 if validates else 500
                    return _Result(probe, HttpTransaction(
                        "POST", probe.url, status, {"content-type": "application/json"},
                        '{"detail":"error id 7f3a"}', 1.0))
                return _Result(probe, HttpTransaction(
                    "POST", probe.url, 200, {"content-type": "application/json"},
                    '{"items":[]}', 1.0))
        return Api()

    inp = InjectableInput(url="https://api.example.com/v1/contracts/search", method="POST",
                          location=InputLocation.JSON_POINTER, name="title",
                          example_value="Lease")
    assert MalformedInputCheck().applies_to(inp)  # the engine asks this before run()
    (f,) = await MalformedInputCheck().run(inp, api(validates=False))
    assert f.evidence["malformed_kind"] == "null-byte" and f.evidence["error_status"] == 500
    assert any("\\u0000" in body for body in sent)  # sent the way a JSON client sends it
    assert await MalformedInputCheck().run(inp, api(validates=True)) == []
