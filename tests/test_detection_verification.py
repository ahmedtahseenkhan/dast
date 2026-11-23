"""Evidence redaction in bodies/evidence, the ``verified`` rule, opt-in
re-verification, CVE emission from server banners, and ``Finding.references``."""

from __future__ import annotations

from dataclasses import replace

from detection import Finding, Severity, reverify
from detection.checks import (
    ReflectedXssCheck,
    ServerBannerCheck,
    VerticalPrivEscCheck,
)
from detection.checks.base import ActiveCheck, finding_for_input
from detection.evidence import (
    DEFAULT_BODY_LIMIT,
    capture,
    redact_evidence,
    redact_text,
    truncate_body,
)
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.s3cr3ts1gnatur3"


def _tx(**over) -> HttpTransaction:  # type: ignore[no-untyped-def]
    base = dict(
        method="GET", url="https://app.example.com/x?q=1", status_code=200,
        response_headers={"content-type": "text/html"}, text="ok", elapsed_ms=1.0,
        request_headers={}, request_body=None,
    )
    base.update(over)
    return HttpTransaction(**base)  # type: ignore[arg-type]


def _finding(**over) -> Finding:  # type: ignore[no-untyped-def]
    base = dict(
        check_id="reflected-xss", title="t", severity=Severity.HIGH, confidence=0.9,
        cwe="CWE-79", target_url="https://app.example.com/x", param="q", location="query",
        owasp="A03:2021 Injection",
    )
    base.update(over)
    return Finding(**base)  # type: ignore[arg-type]


# ------------------------------------------------------------------ body redaction
def test_body_secrets_are_masked_with_prefix() -> None:
    body = (
        f"Authorization: Bearer {JWT}\nuser=bob&password=hunter22&api_key=sk_live_abcdef1234\n"
        '{"access_token": "abcdefgh12345", "client_secret":"zzzzzzzzzz"}\n'
        "aws AKIAIOSFODNN7EXAMPLE\nSet-Cookie: PHPSESSID=abc123def456; path=/\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEsecretkeymaterial\n-----END RSA PRIVATE KEY-----"
    )
    out = redact_text(body)
    for secret in (JWT, "hunter22", "sk_live_abcdef1234", "abcdefgh12345", "zzzzzzzzzz",
                   "AKIAIOSFODNN7EXAMPLE", "abc123def456", "MIIEsecretkeymaterial"):
        assert secret not in out, secret
    assert "password=hunt… [redacted]" in out
    assert "AKIA… [redacted]" in out
    assert "-----BEGIN RSA PRIVATE KEY-----" in out


def test_redaction_is_idempotent() -> None:
    once = redact_text(f"token={JWT} password=hunter22 Basic dXNlcjpwYXNzd29yZA==")
    assert redact_text(once) == once


def test_short_probe_payloads_are_not_masked() -> None:
    """Payloads such as ``password=1'`` are the reproduction, not a credential."""
    text = "password=1' OR '1'='1&token=$(id)"
    assert redact_text(text) == text


def test_capture_redacts_bodies_both_ways() -> None:
    tx = capture(_tx(text=f"<p>{JWT}</p>", request_body="password=hunter22secret"))
    assert tx is not None
    assert JWT not in tx.text and "hunter22secret" not in (tx.request_body or "")


def test_evidence_strings_redacted_recursively_at_choke_point() -> None:
    f = _finding(evidence={"snippet": f"x {JWT}", "nested": [{"v": "api_key=abcdefghijk"}], "n": 3})
    assert JWT not in str(f.evidence) and "abcdefghijk" not in str(f.evidence)
    assert f.evidence["n"] == 3
    assert redact_evidence(f.evidence) == f.evidence  # idempotent


def test_default_cap_and_explicit_truncation_note() -> None:
    assert DEFAULT_BODY_LIMIT == 32768
    out = truncate_body("A" * (DEFAULT_BODY_LIMIT + 100))
    assert out.endswith(f"[truncated 100 bytes; {DEFAULT_BODY_LIMIT + 100} bytes total]")
    assert truncate_body(out) == out


async def test_marker_in_secret_named_param_still_detected() -> None:
    """Redaction happens only on stored evidence: a reflected-XSS check whose input is
    named ``token`` still sees its break-out in the raw response."""

    class Echo:
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            val = probe.params.get("token", "")
            return ProbeResult(probe, _tx(url=probe.url, text=f"<html>{val}</html>"))

    inp = InjectableInput("https://app.example.com/x", "GET", InputLocation.QUERY, "token", "1")
    findings = await ReflectedXssCheck().run(inp, Echo())
    assert findings and findings[0].verified is True
    assert findings[0].evidence["verification_proof"]


# ------------------------------------------------------------------ verified rule
def test_verified_defaults_false() -> None:
    assert _finding().verified is False


def test_finding_for_input_verified_follows_transaction() -> None:
    class C(ActiveCheck):
        check_id, name, cwe = "c", "c", "CWE-1"

        def applies_to(self, inp):  # type: ignore[no-untyped-def]
            return True

        async def run(self, inp, prober):  # type: ignore[no-untyped-def]
            return []

    inp = InjectableInput("https://a/x", "GET", InputLocation.QUERY, "q")
    kw = dict(title="t", confidence=0.5, evidence={}, remediation="r")
    assert finding_for_input(C(), inp, **kw, transaction=_tx()).verified is True
    assert finding_for_input(C(), inp, **kw).verified is False
    assert finding_for_input(C(), inp, **kw, verified=True).verified is True


async def test_vertical_privesc_is_inferential() -> None:
    body = "<html>" + "admin console " * 10 + "</html>"

    class Same:
        """Both identities get the same admin page. Unknown paths 404, as on a real
        server: one that answers every path with that page is a catch-all, and equal
        catch-all pages say nothing about privilege."""

        def __init__(self, nav: str) -> None:
            self.nav = nav  # what this identity's home page links

        async def send(self, probe: ProbeRequest) -> ProbeResult:
            if probe.url.rstrip("/").endswith("/admin"):
                return ProbeResult(probe, _tx(url=probe.url, text=body))
            if probe.url.endswith("/home"):
                return ProbeResult(probe, _tx(url=probe.url, text=f"<nav>{self.nav}</nav>"))
            return ProbeResult(probe, _tx(url=probe.url, text="Not found", status_code=404))

    admin, user = Same('<a href="/admin">Admin</a>'), Same("")
    fs = await VerticalPrivEscCheck(user).run([], ["https://a/home", "https://a/admin"], admin)
    assert fs and fs[0].verified is False
    assert "verification" in fs[0].evidence


# ------------------------------------------------------------------- reverify
class _Replay:
    def __init__(self, text: str, ok: bool = True) -> None:
        self.text, self.ok, self.sent = text, ok, 0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self.sent += 1
        if not self.ok:
            return ProbeResult(probe, None, error="timeout")
        return ProbeResult(probe, _tx(url=probe.url, text=self.text))


def _xss() -> Finding:
    return _finding(
        evidence={"verification_proof": '"><svg onload=1>'}, verified=True,
        transaction=_tx(text='x"><svg onload=1>'),
    )


async def test_reverify_confirms_marker() -> None:
    out = await reverify([_xss()], _Replay('still "><svg onload=1> here'))
    assert out[0].verified is True and out[0].evidence["reverified"] is True


async def test_reverify_downgrades_when_marker_gone() -> None:
    out = await reverify([_xss()], _Replay("&quot;&gt;encoded now"))
    assert out[0].verified is False and out[0].evidence["reverified"] is False


async def test_reverify_bounds_band_and_budget() -> None:
    low = replace(_xss(), severity=Severity.LOW)
    prober = _Replay('"><svg onload=1>')
    out = await reverify([low, _xss(), _xss(), _xss()], prober, max_replays=2)
    assert prober.sent == 2
    assert "reverified" not in out[0].evidence and "reverified" not in out[3].evidence


async def test_reverify_transport_error_keeps_flag() -> None:
    out = await reverify([_xss()], _Replay("", ok=False))
    assert out[0].verified is True and "reverify_error" in out[0].evidence


async def test_reverify_skips_uncaptured_post_body() -> None:
    f = replace(_xss(), location="body", transaction=_tx(method="POST"))
    prober = _Replay("")
    out = await reverify([f], prober)
    assert prober.sent == 0 and "reverify_skipped" in out[0].evidence
    assert out[0].verified is True


# --------------------------------------------------------- server banner CVEs
def test_banner_with_vulnerable_version_carries_cves_but_stays_low() -> None:
    """The CVE band is KnownComponentsCheck's to report, once. Rating the banner by it
    too doubled every vulnerable build as a Critical per URL, and the verified banner
    then outranked the component finding in triage."""
    [f] = ServerBannerCheck().inspect(_tx(response_headers={"server": "Apache/2.4.49"}))
    assert "CVE-2021-41773" in f.evidence["cves"]
    assert "CVE-2021-41773" in f.remediation and "Known-vulnerable component" in f.remediation
    assert f.severity is Severity.LOW
    assert f.cvss is not None and f.cvss.rating != "Critical"
    nvd = "https://nvd.nist.gov/vuln/detail/CVE-"
    assert any(r.startswith(nvd) for r in f.evidence["references"])
    assert f.verified is True and "verification" in f.evidence


def test_banner_without_feed_match_stays_low() -> None:
    [f] = ServerBannerCheck().inspect(_tx(response_headers={"server": "SomeServer/9.9"}))
    assert f.severity is Severity.LOW and "cves" not in f.evidence


# ----------------------------------------------------------------- references
def test_finding_references() -> None:
    f = _finding(
        cwe="CWE-1035", owasp="A06:2021 Vulnerable and Outdated Components",
        evidence={"cves": ["CVE-2021-41773"], "references": ["https://example.org/adv"]},
    )
    assert f.references == [
        "https://cwe.mitre.org/data/definitions/1035.html",
        "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
        "https://example.org/adv",
    ]
