"""Every CWE and finding id the scanner emits is mapped (report-claims R16, R28).

The tables were filled in by hand and fell behind the checks: CWE-284 (authorization
bypass) and CWE-269 (vertical privilege escalation) mapped to no compliance control,
so the OWASP Top 10 table printed "A01 Broken Access Control: No issues observed"
beside both findings; ten emitted CWEs showed STRIDE "Not determined". The emitted
set is read from the source (tests/_emitted.py), so these fail when a check adds a
CWE or an id that no table covers.
"""

from __future__ import annotations

from detection.stride import stride_for_cwe
from reports.compliance.mappings import STANDARDS
from reports.executive import category_for
from tests._emitted import emitted_cwes, emitted_ids

#: Class ids no finding is reported under: the class emits its findings under other
#: ids (csp-unsafe-inline …, missing-sri-script …).
_CONTAINER_IDS = frozenset({"csp-weak-directive", "missing-sri"})


def _key(cwe: str) -> int:
    return int(cwe.split("-")[1])


def test_the_source_scan_finds_the_known_cwes() -> None:
    # Guards the scanner of the source itself: if it found nothing, every test below
    # would pass vacuously.
    assert {"CWE-89", "CWE-79", "CWE-284", "CWE-269", "CWE-1004"} <= emitted_cwes()
    assert {"sql-injection", "csp-unsafe-inline", "email-dmarc-weak"} <= emitted_ids()


def test_every_emitted_cwe_has_an_owasp_top10_category() -> None:
    top10 = {c for control in STANDARDS["owasp-top10"].controls for c in control.cwes}
    missing = sorted(emitted_cwes() - top10, key=_key)
    assert not missing, f"emitted CWEs in no OWASP Top 10 control: {missing}"


def test_access_control_failures_land_in_a01() -> None:
    (a01,) = [c for c in STANDARDS["owasp-top10"].controls if c.id == "A01"]
    assert {"CWE-284", "CWE-269", "CWE-639"} <= a01.cwes


def test_every_emitted_cwe_has_a_stride_category() -> None:
    missing = sorted((c for c in emitted_cwes() if not stride_for_cwe(c)), key=_key)
    assert not missing, f"emitted CWEs with no STRIDE category: {missing}"


def test_every_mobile_cwe_has_a_stride_and_masvs_category() -> None:
    # The mobile analyser's CWEs (left out of emitted_cwes(), which guards the web
    # tables) read "Not determined" in STRIDE: hard-coded credentials, exported
    # components, debug builds.
    import re
    from pathlib import Path

    from reports.mobile_report import _CWE_TO_CATEGORY

    root = Path(__file__).resolve().parent.parent / "mobile"
    cwes = {c for p in root.rglob("*.py") for c in re.findall(r'"(CWE-\d+)"', p.read_text())}
    assert cwes, "no mobile CWEs found: has the analyser moved?"
    assert not sorted(c for c in cwes if not stride_for_cwe(c))
    assert not sorted(cwes - set(_CWE_TO_CATEGORY))


def test_every_control_cwe_is_one_the_scanner_emits() -> None:
    # The reverse direction: a control listing a CWE nothing emits can never fail,
    # and reads as "assessed" when it was not.
    emitted = emitted_cwes()
    for standard in STANDARDS.values():
        for control in standard.controls:
            dead = sorted(control.cwes - emitted, key=_key)
            assert not dead, f"{standard.name} {control.id} lists unemitted {dead}"


def test_every_emitted_id_has_an_executive_category() -> None:
    other = sorted(i for i in emitted_ids() - _CONTAINER_IDS if category_for(i).key == "other")
    assert not other, f"finding ids the executive report files under 'other': {other}"


# ----------------------------------------------- the rendered case (R16, ranked #1)
def test_an_access_control_bypass_is_an_a01_gap_not_no_issues() -> None:
    """The audit's rendered report: "A01 Broken Access Control: No issues observed"
    printed beside an authorization bypass and a vertical privilege escalation."""
    from datetime import UTC, datetime

    from detection import Finding, Severity
    from reports import ScanReport
    from reports.compliance import build_compliance_report
    from reports.compliance.model import ControlStatus

    # As the checks emit them: the bypass reproduced (verified); the vertical
    # escalation is a path heuristic, unverified, so on its own it would be "to confirm".
    def finding(check_id: str, cwe: str, verified: bool) -> Finding:
        return Finding(check_id=check_id, title=check_id, severity=Severity.HIGH,
                       confidence=0.9, cwe=cwe, target_url="https://app.example.com/admin",
                       verified=verified)

    t = datetime(2026, 1, 1, tzinfo=UTC)
    report = ScanReport(
        scan_id="s", target="app.example.com", seed_url="https://app.example.com/",
        status="completed", started_at=t, finished_at=t, generated_at=t,
        findings=[finding("authorization-bypass", "CWE-284", True),
                  finding("vertical-privilege-escalation", "CWE-269", False)],
        scope_rules=[], authorizations=[], stats={"pages_crawled": 3},
    )
    top10 = build_compliance_report(report, ["owasp-top10"]).get("owasp-top10")
    assert top10 is not None
    (a01,) = [c for c in top10.controls if c.control.id == "A01"]
    assert a01.status is ControlStatus.GAP
    assert {f.check_id for f in a01.findings} == {
        "authorization-bypass", "vertical-privilege-escalation"}


# --------------------------------------------- a coverage note carries no weakness
import httpx  # noqa: E402
import respx  # noqa: E402


@respx.mock
async def test_the_coverage_note_maps_to_no_weakness() -> None:
    """Pages only the signed-in scan reached mean the login works. As CWE-200 / A01 /
    5.3 that note became PCI, SOC2 and GDPR gaps and could lead the priority list."""
    from api.state import AppState, ScanRecord
    from reports import ScanReport
    from reports.compliance import build_compliance_report
    from scanner.scope import ScopeConfig, ScopeRule

    st = AppState(audit_path=None)
    st.set_scope_config(
        ScopeConfig(rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    st.authorize("app.example.com", authorized_by="tester@corp")
    respx.route(host="app.example.com").mock(return_value=httpx.Response(401, text="no"))
    record = ScanRecord(id="s", seed_url="https://app.example.com/", target="app.example.com",
                        auth_headers={"Authorization": "Bearer t"})
    (note,) = await st._auth_coverage_finding(record, ["https://app.example.com/account"])
    assert (note.cwe, note.owasp) == ("", "")
    assert note.cvss is not None and note.cvss.score == 0.0

    from datetime import UTC, datetime

    t = datetime(2026, 1, 1, tzinfo=UTC)
    report = ScanReport(scan_id="s", target="app.example.com", seed_url=record.seed_url,
                        status="completed", started_at=t, finished_at=t, generated_at=t,
                        findings=[note], scope_rules=[], authorizations=[],
                        stats={"pages_crawled": 3})
    gaps = [c for s in build_compliance_report(report).standards for c in s.controls if c.findings]
    assert gaps == []
