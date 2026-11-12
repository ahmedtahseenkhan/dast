"""SPF/DMARC posture classifier (pure, no network)."""

from __future__ import annotations

from recon.email_security import apex_domain, classify_email_security


def _kinds(weaknesses) -> set[str]:
    return {w.kind for w in weaknesses}


def test_apex_domain_reduces_subdomain() -> None:
    assert apex_domain("api.staging.example.com") == "example.com"
    assert apex_domain("example.com") == "example.com"
    # A bare label or an IP has no organisational domain to publish SPF/DMARC at.
    assert apex_domain("localhost") == ""
    assert apex_domain("10.0.0.5") == ""


def test_apex_domain_respects_public_suffix_list() -> None:
    # ``com.pk`` is a public suffix; the organisation is ``easypaisa``. The old
    # last-two-labels heuristic returned ``com.pk`` and looked up someone else's DMARC.
    assert apex_domain("www.easypaisa.com.pk") == "easypaisa.com.pk"
    assert apex_domain("shop.example.co.uk") == "example.co.uk"
    assert apex_domain("com.pk") == ""


def test_missing_both_flagged() -> None:
    w = classify_email_security("example.com", [], [])
    assert _kinds(w) == {"spf-missing", "dmarc-missing"}


def test_strong_spf_and_dmarc_clean() -> None:
    w = classify_email_security(
        "example.com",
        ["v=spf1 include:_spf.google.com -all"],
        ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
    )
    assert w == []


def test_softfail_spf_is_acceptable() -> None:
    # ~all (softfail) still counts as enforcement — not flagged.
    w = classify_email_security(
        "example.com", ["v=spf1 include:mailgun.org ~all"], ["v=DMARC1; p=quarantine"]
    )
    assert w == []


def test_permissive_spf_flagged() -> None:
    w = classify_email_security(
        "example.com", ["v=spf1 include:x.com +all"], ["v=DMARC1; p=reject"]
    )
    assert _kinds(w) == {"spf-weak"}


def test_spf_without_all_qualifier_flagged() -> None:
    w = classify_email_security(
        "example.com", ["v=spf1 include:x.com"], ["v=DMARC1; p=reject"]
    )
    assert _kinds(w) == {"spf-weak"}


def test_dmarc_none_is_monitoring_only() -> None:
    w = classify_email_security(
        "example.com", ["v=spf1 -all"], ["v=DMARC1; p=none; rua=mailto:x@example.com"]
    )
    assert _kinds(w) == {"dmarc-weak"}


# ------------------------------------------------- a failed lookup is not "no record"
import dns.asyncresolver  # noqa: E402
import dns.resolver  # noqa: E402
import pytest  # noqa: E402

from recon.email_security import probe_email_security  # noqa: E402


def _resolver(answers: dict):  # type: ignore[no-untyped-def]
    """A stand-in for dnspython's resolver: ``answers[name]`` is a TXT list to
    return or an exception class to raise. Records the lifetime it was given."""

    class _TXT:
        def __init__(self, text: str) -> None:
            self.strings = [text.encode()]

    class _Resolver:
        lifetimes: list[float] = []

        def __init__(self) -> None:
            self.lifetime = 0.0

        async def resolve(self, name: str, rdtype: str):  # type: ignore[no-untyped-def]
            _Resolver.lifetimes.append(self.lifetime)
            result = answers[name]
            if isinstance(result, type) and issubclass(result, Exception):
                raise result()
            return [_TXT(t) for t in result]

    return _Resolver


@pytest.mark.live_dns_stub_off
@pytest.mark.parametrize("failure", [
    dns.resolver.LifetimeTimeout, dns.resolver.NoNameservers, dns.resolver.NoResolverConfiguration,
], ids=["timeout", "no-nameservers", "no-resolver-config"])
async def test_a_failed_lookup_reports_nothing_and_says_so(monkeypatch, failure) -> None:  # type: ignore[no-untyped-def]
    """The scan used to report "No SPF record" and "No DMARC record" (Low, 0.9) for a
    domain with both, whenever DNS timed out."""
    monkeypatch.setattr(dns.asyncresolver, "Resolver", _resolver(
        {"example.com": failure, "_dmarc.example.com": failure}))
    result = await probe_email_security("app.example.com")
    assert result.weaknesses == []
    assert result.unresolved == ["example.com", "_dmarc.example.com"]


@pytest.mark.live_dns_stub_off
async def test_a_domain_that_publishes_nothing_is_still_reported(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(dns.asyncresolver, "Resolver", _resolver(
        {"example.com": dns.resolver.NoAnswer, "_dmarc.example.com": dns.resolver.NXDOMAIN}))
    result = await probe_email_security("app.example.com")
    assert _kinds(result.weaknesses) == {"spf-missing", "dmarc-missing"}
    assert result.unresolved == []


@pytest.mark.live_dns_stub_off
async def test_one_half_failing_judges_only_the_other(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(dns.asyncresolver, "Resolver", _resolver(
        {"example.com": ["v=spf1 +all"], "_dmarc.example.com": dns.resolver.LifetimeTimeout}))
    result = await probe_email_security("app.example.com")
    assert _kinds(result.weaknesses) == {"spf-weak"}
    assert result.unresolved == ["_dmarc.example.com"]


@pytest.mark.live_dns_stub_off
async def test_the_timeout_reaches_the_resolver_that_runs_the_query(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """The lifetime used to be set on a resolver that was never asked anything."""
    fake = _resolver({"example.com": ["v=spf1 -all"], "_dmarc.example.com": ["v=DMARC1; p=reject"]})
    monkeypatch.setattr(dns.asyncresolver, "Resolver", fake)
    result = await probe_email_security("app.example.com", timeout=2.5)
    assert result.weaknesses == [] and result.unresolved == []
    assert fake.lifetimes == [2.5, 2.5]


def test_an_unresolved_lookup_becomes_a_coverage_warning() -> None:
    from api.state import AppState

    st = AppState(audit_path=None)
    record = st.create_scan("https://app.example.com/")
    record.dns_unresolved = ["example.com", "_dmarc.example.com"]
    assert any("SPF/DMARC was not assessed for example.com, _dmarc.example.com" in w
               for w in st.coverage_warnings(record))
