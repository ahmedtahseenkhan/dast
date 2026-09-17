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
