"""Every finding says how it was established: confirmed, observed or inferred.

Reports said "weakness was confirmed" of every finding (a "Possible" one, a note, a
lockout that simply did not appear), described DNS and TLS findings "on GET
https://…", called burst checks "observed directly", promised "HTTP N with the
evidence present" for timing proofs, and counted absences as "confirmed with
reproducible evidence" (report-claims R5, R23-R25). detection/provenance.py
classifies every id; these tests guard the table and the wording it drives.
"""

from __future__ import annotations

from datetime import UTC, datetime

from detection import Finding, Severity
from detection.provenance import (
    _CONFIRMED_IDS,
    _INFERRED_IDS,
    _OBSERVED_IDS,
    CLASSIFIED,
    provenance_for,
)
from reports import ScanReport, render_html, to_json
from reports.executive import build_brief
from reports.html_report import _description, _no_transaction_basis
from reports.reproduction import reproduction_notes
from scanner.transport import HttpTransaction
from tests._emitted import emitted_ids

HOST = "app.example.com"
T0 = datetime(2026, 11, 1, tzinfo=UTC)


def _tx(url: str = f"https://{HOST}/search") -> HttpTransaction:
    return HttpTransaction(method="GET", url=url, status_code=200, response_headers={},
                           text="ok", elapsed_ms=12)


def _f(check: str, sev: Severity = Severity.HIGH, *, title: str = "", location: str = "",
       evidence: dict | None = None, tx: HttpTransaction | None = None,
       verified: bool = True, path: str = "/search") -> Finding:
    return Finding(check_id=check, title=title or f"{check} title", severity=sev,
                   confidence=0.9, cwe="CWE-89", target_url=f"https://{HOST}{path}",
                   location=location, evidence=evidence or {}, transaction=tx,
                   verified=verified)


def _report(findings: list[Finding]) -> ScanReport:
    return ScanReport(scan_id="s1", target=HOST, seed_url=f"https://{HOST}/",
                      status="completed", started_at=T0, finished_at=T0, generated_at=T0,
                      findings=findings,
                      stats={"profile": "deep", "active": True, "authenticated": True})


# ---------------------------------------------------------------- the registry
def test_every_emitted_id_has_a_provenance() -> None:
    missing = emitted_ids() - CLASSIFIED
    assert not missing, f"classify these in detection/provenance.py: {sorted(missing)}"


def test_no_classified_id_is_dead() -> None:
    dead = CLASSIFIED - emitted_ids()
    assert not dead, f"no longer emitted, remove from detection/provenance.py: {sorted(dead)}"


def test_each_id_has_one_provenance() -> None:
    assert not (_CONFIRMED_IDS & _OBSERVED_IDS)
    assert not (_CONFIRMED_IDS & _INFERRED_IDS)
    assert not (_OBSERVED_IDS & _INFERRED_IDS)


def test_what_was_measured_lowers_the_claim() -> None:
    assert provenance_for("sql-injection", evidence={"technique": "error-based"}) == "confirmed"
    assert provenance_for("sql-injection",
                          evidence={"technique": "time-based blind"}) == "inferred"
    assert provenance_for("nosql-injection",
                          evidence={"technique": "boolean-based"}) == "inferred"
    assert provenance_for("reflected-xss", title="Possible reflected XSS") == "inferred"
    assert provenance_for("cloud-storage-exposure", kind="note") == "observed"
    assert provenance_for("an-id-nobody-classified") == "inferred"  # never overclaims


# --------------------------------------------------------------------- wording
def test_the_lead_says_confirmed_only_when_it_was() -> None:  # R23
    assert "weakness was confirmed" in _description(
        _f("sql-injection", evidence={"technique": "error-based"}))
    assert "weakness was observed" in _description(_f("security-headers", Severity.LOW))
    lockout = _description(_f("weak-lockout", Severity.MEDIUM))
    assert "weakness is indicated" in lockout and "was confirmed" not in lockout
    assert "absence of a control across repeated attempts" in lockout
    assert "note was observed" in _description(
        _f("security-txt-missing", Severity.INFO, path="/.well-known/security.txt"))


def test_dns_and_tls_findings_name_the_host_not_a_request() -> None:  # R23
    dmarc = _description(_f("email-dmarc-missing", Severity.LOW, location="dns", path="/"))
    assert f"for <code>{HOST}</code>" in dmarc and "GET https://" not in dmarc


def test_a_finding_without_a_request_says_what_its_proof_is() -> None:  # R24
    assert _no_transaction_basis(_f("weak-lockout")).startswith("Inferred from the absence")
    assert "plain HTTP" in _no_transaction_basis(
        _f("insecure-transport", location="transport"))
    assert "TLS handshake" in _no_transaction_basis(
        _f("tls-configuration", location="transport"))
    assert "conflicting framing" in _no_transaction_basis(
        _f("http-request-smuggling", location="transport"))
    assert _no_transaction_basis(_f("logout-not-invalidated")).startswith("Confirmed by a "
                                                                          "sequence")


def test_the_expected_result_fits_the_proof() -> None:  # R25
    def expected(f: Finding) -> str:
        return next(n for n in reproduction_notes(f) if n.startswith("Expected"))

    assert "noticeably slower" in expected(
        _f("sql-injection", evidence={"technique": "time-based blind"}, tx=_tx()))
    assert "control request" in expected(
        _f("sql-injection", evidence={"technique": "boolean-based"}, tx=_tx()))
    assert "what it records as missing is absent" in expected(
        _f("security-headers", Severity.LOW, tx=_tx()))
    assert "present in the response" in expected(
        _f("sql-injection", evidence={"technique": "error-based"}, tx=_tx()))


def test_the_brief_counts_what_needs_a_person() -> None:  # R5
    # An absence observed directly needs no replay; an inferred one needs a look.
    settled = build_brief(_report([_f("security-headers", Severity.LOW, path="/"),
                                   _f("sql-injection")]))
    assert "Each one is confirmed or observed directly" in settled.overview[1]
    mixed = build_brief(_report([_f("security-headers", Severity.LOW, path="/"),
                                 _f("weak-lockout", Severity.MEDIUM, path="/login")]))
    assert "1 of 2 are confirmed or observed directly; 1 needs a short manual check" in \
        mixed.overview[1]


def test_reports_carry_the_provenance() -> None:
    doc = to_json(_report([_f("sql-injection"), _f("weak-lockout", Severity.MEDIUM)]))
    assert {f["check_id"]: f["provenance"] for f in doc["findings"]} == {
        "sql-injection": "confirmed", "weak-lockout": "inferred"}
    html = render_html(_report([_f("weak-lockout", Severity.MEDIUM)]))
    assert "weakness is indicated" in html
