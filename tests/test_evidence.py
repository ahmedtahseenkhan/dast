"""Evidence capture: redaction, truncation, and how the proving transaction reaches
the report.

The property under test that matters most is negative: a report is a document that
leaves our control, so nothing that lets someone impersonate the scan may appear in
it, and nothing in a captured response body may render as live markup.
"""

from __future__ import annotations

from datetime import UTC, datetime

from detection import Finding, Severity
from detection.evidence import (
    DEFAULT_BODY_LIMIT,
    capture,
    from_dict,
    redact_headers,
    redact_value,
    to_dict,
    truncate_body,
)
from reports import ScanReport, render_html, to_json
from scanner.transport import HttpTransaction

BEARER = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.s3cr3ts1gnatur3"
SESSION = "PHPSESSID=a1b2c3d4e5f6; security=low"


def _tx(**over) -> HttpTransaction:  # type: ignore[no-untyped-def]
    base = dict(
        method="GET",
        url="https://app.example.com/search?q=1%27",
        status_code=500,
        response_headers={"content-type": "text/html", "server": "nginx/1.18.0"},
        text="You have an error in your SQL syntax near ''1''",
        elapsed_ms=42.5,
        request_headers={"Authorization": f"Bearer {BEARER}", "Accept": "*/*"},
        request_body=None,
    )
    base.update(over)
    return HttpTransaction(**base)  # type: ignore[arg-type]


# --------------------------------------------------------------------- redaction
def test_redact_value_keeps_scheme_and_short_prefix() -> None:
    out = redact_value(f"Bearer {BEARER}")
    assert out.startswith("Bearer eyJh")
    assert "[redacted]" in out
    assert BEARER not in out


def test_redact_value_handles_opaque_credential() -> None:
    out = redact_value("a1b2c3d4e5f6g7h8")
    assert out == "a1b2… [redacted]"
    assert "g7h8" not in out


def test_redact_headers_masks_credentials_and_keeps_the_rest() -> None:
    headers = {
        "Authorization": f"Bearer {BEARER}",
        "Cookie": SESSION,
        "X-API-Key": "sk_live_9f8e7d6c",
        "Accept": "application/json",
        "User-Agent": "NovaScan",
    }
    out = redact_headers(headers)
    assert BEARER not in str(out)
    assert "PHPSESSID=a1b2c3d4e5f6" not in str(out)
    assert "sk_live_9f8e7d6c" not in str(out)
    # Non-credential headers survive intact — they are diagnostic, not secret.
    assert out["Accept"] == "application/json"
    assert out["User-Agent"] == "NovaScan"
    # Header names are preserved so the reader still sees which auth was in play.
    assert set(out) == set(headers)


def test_redact_headers_is_case_insensitive() -> None:
    out = redact_headers({"AUTHORIZATION": f"Bearer {BEARER}", "cookie": SESSION})
    assert BEARER not in str(out)
    assert "a1b2c3d4e5f6" not in str(out)


def test_redact_headers_accepts_extra_names() -> None:
    out = redact_headers({"X-Tenant-Token": "abcdef123456"}, extra={"x-tenant-token"})
    assert "abcdef123456" not in str(out)


# -------------------------------------------------------------------- truncation
def test_truncate_body_marks_the_cut_explicitly() -> None:
    out = truncate_body("A" * (DEFAULT_BODY_LIMIT + 500))
    assert len(out) < DEFAULT_BODY_LIMIT + 200
    assert "truncated" in out
    assert str(DEFAULT_BODY_LIMIT + 500) in out  # original size is stated


def test_truncate_body_leaves_short_bodies_untouched() -> None:
    assert truncate_body("short") == "short"


# ----------------------------------------------------------------------- capture
def test_capture_redacts_both_directions_and_caps_the_body() -> None:
    tx = capture(
        _tx(
            text="X" * (DEFAULT_BODY_LIMIT + 100),
            response_headers={"set-cookie": "session=deadbeefcafe; HttpOnly"},
        )
    )
    assert tx is not None
    assert BEARER not in str(tx.request_headers)
    assert "deadbeefcafe" not in str(tx.response_headers)
    assert "truncated" in tx.text


def test_capture_passes_none_through() -> None:
    assert capture(None) is None


def test_capture_preserves_the_facts_a_reviewer_needs() -> None:
    tx = capture(_tx())
    assert tx is not None
    assert tx.method == "GET"
    assert tx.status_code == 500
    assert "q=1%27" in tx.url
    assert "SQL syntax" in tx.text
    assert tx.elapsed_ms == 42.5


def test_transaction_round_trips_through_dict() -> None:
    original = capture(_tx(request_body="q=1'"))
    restored = from_dict(to_dict(original))
    assert restored == original


def test_from_dict_tolerates_missing_keys_from_older_rows() -> None:
    assert from_dict({"url": "https://x/"}).status_code == 0
    assert from_dict(None) is None
    assert from_dict({}) is None


# ------------------------------------------------- the transaction is not identity
def test_transaction_does_not_affect_fingerprint() -> None:
    """Triage state is keyed on fingerprint. If captured evidence entered it, every
    rescan would mint a new fingerprint and orphan the user's verdicts."""
    without = _finding()
    with_tx = _finding(transaction=capture(_tx()))
    other_tx = _finding(transaction=capture(_tx(status_code=200, text="different")))
    assert without.fingerprint == with_tx.fingerprint == other_tx.fingerprint


def _finding(**over) -> Finding:  # type: ignore[no-untyped-def]
    base = dict(
        check_id="sql-injection",
        title="SQL injection (error-based)",
        severity=Severity.HIGH,
        confidence=0.95,
        cwe="CWE-89",
        target_url="https://app.example.com/search",
        param="q",
        location="query",
        method="GET",
        evidence={"technique": "error-based"},
        remediation="Use parameterised queries.",
    )
    base.update(over)
    return Finding(**base)  # type: ignore[arg-type]


def test_finding_redacts_a_raw_transaction_at_construction() -> None:
    """The choke point: a check that builds Finding() directly with a *raw*
    transaction (never calling capture itself) must still have its credentials
    masked. This is the bypass a security review found — site checks attaching the
    raw proving transaction leaked live bearer tokens and session cookies into
    reports and the database. __post_init__ closes it for every construction path.
    """
    raw = _tx(
        request_headers={"Authorization": f"Bearer {BEARER}", "Cookie": SESSION, "Accept": "*/*"}
    )
    finding = _finding(transaction=raw)  # note: raw, NOT capture(raw)
    assert finding.transaction is not None
    assert BEARER not in str(finding.transaction.request_headers)
    assert "PHPSESSID=a1b2c3d4e5f6" not in str(finding.transaction.request_headers)
    assert "[redacted]" in str(finding.transaction.request_headers)
    # Non-credential headers are untouched.
    assert finding.transaction.request_headers["Accept"] == "*/*"


def test_replace_does_not_double_truncate() -> None:
    """CVSS stamping uses dataclasses.replace, which re-runs __post_init__. The
    capture must be idempotent so the body is not re-cut or double-marked."""
    from dataclasses import replace

    from detection.cvss import FULL_COMPROMISE

    big = _finding(transaction=_tx(text="X" * (DEFAULT_BODY_LIMIT + 500)))
    once = big.transaction.text
    twice = replace(big, cvss=FULL_COMPROMISE).transaction.text
    assert once == twice
    assert once.count("truncated (") == 1


def _report(findings) -> ScanReport:  # type: ignore[no-untyped-def]
    return ScanReport(
        scan_id="scan1",
        target="app.example.com",
        seed_url="https://app.example.com/",
        status="completed",
        started_at=datetime(2026, 1, 1, tzinfo=UTC),
        finished_at=datetime(2026, 1, 1, tzinfo=UTC),
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        findings=findings,
        scope_rules=[],
        authorizations=[],
        stats={},
    )


# ------------------------------------------------------------------ in the report
def test_html_report_shows_the_real_request_and_response() -> None:
    html = render_html(_report([_finding(transaction=capture(_tx()))]))
    assert "GET /search?q=1%27 HTTP/1.1" in html
    assert "Host: app.example.com" in html
    assert "HTTP/1.1 500" in html
    assert "SQL syntax" in html  # the response is the proof, and it is shown


def test_html_report_never_prints_a_credential() -> None:
    html = render_html(_report([_finding(transaction=capture(_tx()))]))
    assert BEARER not in html
    assert "[redacted]" in html


def test_html_report_cannot_self_xss_from_a_response_body() -> None:
    """A captured response body is attacker-controlled by definition — it contains
    the payload we injected. It must never render as live markup."""
    hostile = '<script>alert(document.domain)</script><img src=x onerror=alert(1)>'
    html = render_html(
        _report([_finding(transaction=capture(_tx(text=hostile, status_code=200)))])
    )
    assert "<script>alert(document.domain)</script>" not in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;script&gt;" in html  # present, but inert


def test_html_report_escapes_hostile_header_values() -> None:
    html = render_html(
        _report([
            _finding(
                transaction=capture(
                    _tx(response_headers={"x-echo": "</pre><script>alert(1)</script>"})
                )
            )
        ])
    )
    assert "<script>alert(1)</script>" not in html


def test_html_report_is_honest_about_blind_findings() -> None:
    """A blind finding has no proving response. The report must say so rather than
    show a request block that proves nothing."""
    html = render_html(_report([_finding(check_id="command-injection-oob")]))
    assert "out-of-band" in html
    assert "HTTP request" not in html


def test_json_report_carries_the_transaction() -> None:
    data = to_json(_report([_finding(transaction=capture(_tx()))]))
    tx = data["findings"][0]["transaction"]
    assert tx["status_code"] == 500
    assert "SQL syntax" in tx["text"]
    assert BEARER not in str(tx)


def test_json_report_transaction_is_null_for_blind_findings() -> None:
    data = to_json(_report([_finding()]))
    assert data["findings"][0]["transaction"] is None
