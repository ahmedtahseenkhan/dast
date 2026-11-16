"""One finding per thing, at the scope it lives at (detection/aggregation.py).

The old key (check_id, target_url, param, location) was wrong both ways: a host-wide
header was one finding per crawled page (52 of 82 on one client scan), while two
distinct things one check found at one URL (Apache and PHP in a banner, two JWT
weaknesses, Unix and Windows paths) collapsed into whichever was most confident.
These pin the fix, and the transition: unchanged fingerprints stay byte-identical,
recorded verdicts follow a finding to its new fingerprint only when they were given
to it, and a diff against an older scan does not read the change as "fixed + new".
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

from detection import Finding, Severity
from detection.aggregation import HOST_LEVEL, normalize
from detection.checks import PathDisclosureCheck, SecurityHeadersCheck, ServerBannerCheck
from detection.orchestrator import LocalDetectionEngine
from reports.diff import compute_diff
from reports.suppression import RuleShape, matches, path_pattern, shape_for
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult
from storage import Database, Repository

HOST = "https://app.example.com"
_HTML = {"content-type": "text/html; charset=utf-8", "server": "Apache/2.4.29"}


def _page(path: str, headers: dict | None = None, body: str = "<p>ok</p>") -> HttpTransaction:
    return HttpTransaction("GET", f"{HOST}{path}", 200, headers or dict(_HTML), body, 1.0)


def _old_fingerprint(f: Finding) -> str:
    """The fingerprint formula before subjects and host-level reporting."""
    raw = "|".join((f.check_id, f.target_url, f.param or "", f.location or ""))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _component(product: str, version: str, path: str = "/", conf: float = 0.8,
               sev: Severity = Severity.HIGH) -> Finding:
    return Finding(
        check_id="known-vulnerable-component", title=f"Vulnerable {product}",
        severity=sev, confidence=conf, cwe="CWE-1035", target_url=f"{HOST}{path}",
        location="header", evidence={"product": product, "version": version},
    )


def _xss(path: str) -> Finding:
    return Finding(check_id="reflected-xss", title="Reflected XSS", severity=Severity.HIGH,
                   confidence=0.9, cwe="CWE-79", target_url=f"{HOST}{path}", param="q",
                   location="query")


# ------------------------------------------------------------ too fine: per page
def test_a_header_missing_site_wide_is_one_finding_per_header_not_per_page() -> None:
    raw = [f for i in range(26) for f in SecurityHeadersCheck().inspect(_page(f"/p{i}"))]
    out = normalize(raw)
    headers = [f for f in out if f.check_id == "security-headers"]
    assert len(raw) == 26 and len(headers) == len(raw[0].evidence["missing"])
    for f in headers:
        assert f.target_url == f"{HOST}/"
        assert f.evidence["affected_url_count"] == 26 and len(f.evidence["missing"]) == 1
        assert f.subject and f.subject in f.title.lower()


def test_pages_that_differ_keep_their_own_findings() -> None:
    hsts = {**_HTML, "strict-transport-security": "max-age=31536000"}
    raw = [*SecurityHeadersCheck().inspect(_page("/a")),
           *SecurityHeadersCheck().inspect(_page("/b", hsts))]
    by_subject = {f.subject: f for f in normalize(raw)}
    assert by_subject["strict-transport-security"].evidence["affected_urls"] == [f"{HOST}/a"]
    assert by_subject["content-security-policy"].evidence["affected_url_count"] == 2


def test_a_host_level_finding_seen_on_one_page_has_the_same_fingerprint_as_on_many() -> None:
    one = normalize(ServerBannerCheck().inspect(_page("/only")))
    many = normalize([f for i in range(5) for f in ServerBannerCheck().inspect(_page(f"/{i}"))])
    assert [f.fingerprint for f in one] == [f.fingerprint for f in many]


# ---------------------------------------------------------- too coarse: siblings
def test_every_component_on_one_page_is_kept() -> None:
    """The audit's case: Apache, OpenSSL and PHP in one banner kept only Apache."""
    out = normalize([_component("Apache", "2.4.29", conf=0.9),
                     _component("OpenSSL", "1.0.2k"),
                     _component("PHP", "7.2.1", sev=Severity.CRITICAL)])
    assert sorted(f.evidence["product"] for f in out) == ["Apache", "OpenSSL", "PHP"]
    assert len({f.fingerprint for f in out}) == 3


def test_distinct_branches_of_one_check_at_one_url_are_kept() -> None:
    unix_and_win = _page("/err", body="at /var/www/app/index.php and C:\\inetpub\\wwwroot\\a.aspx")
    paths = normalize(PathDisclosureCheck().inspect(unix_and_win))
    assert sorted(f.title for f in paths) == ["Unix path disclosure", "Windows path disclosure"]
    jwt = [Finding(check_id="jwt-weakness", title=t, severity=s, confidence=1.0,
                   cwe="CWE-347", target_url=f"{HOST}/", location="jwt")
           for t, s in (("JWT accepts alg=none (unsigned token)", Severity.HIGH),
                        ("JWT without an expiration (exp) claim", Severity.LOW))]
    assert len(normalize(jwt)) == 2


# ------------------------------------------------------------ what must not move
def test_findings_the_defect_never_touched_keep_their_exact_fingerprint() -> None:
    out = normalize([_xss("/search"), _xss("/find")])
    assert len(out) == 2  # per-input findings are not merged across URLs
    for f in out:
        assert f.fingerprint == _old_fingerprint(f) and not f.legacy_fingerprints
    assert "reflected-xss" not in HOST_LEVEL


def test_normalize_is_idempotent() -> None:
    raw = [f for i in range(3) for f in SecurityHeadersCheck().inspect(_page(f"/p{i}"))]
    raw += [_component("Apache", "2.4.29"), _component("PHP", "7.2.1"), _xss("/s")]
    def shape(fs: list[Finding]) -> list[tuple[str, dict]]:
        return [(f.fingerprint, f.evidence) for f in fs]

    once = normalize(raw)
    assert shape(normalize(once)) == shape(once)


# ---------------------------------------------------------------- the transition
def test_legacy_fingerprints_name_only_what_a_finding_replaces() -> None:
    pages = [f for i in range(3) for f in ServerBannerCheck().inspect(_page(f"/p{i}"))]
    (banner,) = normalize(pages)
    assert banner.legacy_fingerprints == {_old_fingerprint(p) for p in pages}
    # Under the old key only the most confident component on a page was reported. Only
    # that one may inherit the fingerprint; the PHP finding behind it never had it.
    apache, php = normalize([_component("Apache", "2.4.29", conf=0.9),
                             _component("PHP", "7.2.1", conf=0.8)])
    assert apache.legacy_fingerprints == {_old_fingerprint(apache)}
    assert php.legacy_fingerprints == frozenset()


def _repo(tmp_path) -> Repository:  # type: ignore[no-untyped-def]
    repo = Repository(Database(f"sqlite:///{tmp_path}/agg.db"))
    for sid in ("old", "new"):
        repo.create_scan({"id": sid, "seed_url": f"{HOST}/", "target": "app.example.com",
                          "status": "completed", "created_at": datetime.now(UTC), "result": {}})
    return repo


def _verdict(repo: Repository, fp: str, status: str) -> None:
    repo.set_triage(fp, status, "reviewed", "alice", datetime(2026, 10, 1, tzinfo=UTC))


def test_a_unanimous_per_page_verdict_carries_to_the_host_level_finding(tmp_path) -> None:  # type: ignore[no-untyped-def]
    repo = _repo(tmp_path)
    pages = [f for i in range(3) for f in ServerBannerCheck().inspect(_page(f"/p{i}"))]
    repo.save_findings("old", pages)
    for p in pages:
        _verdict(repo, p.fingerprint, "accepted_risk")
    (banner,) = normalize(pages)
    repo.save_findings("new", [banner])
    carried = repo.get_triage_map([banner.fingerprint])[banner.fingerprint]
    assert carried["status"] == "accepted_risk" and carried["note"] == "reviewed"


def test_a_split_verdict_is_not_stretched_over_the_merged_finding(tmp_path) -> None:  # type: ignore[no-untyped-def]
    repo = _repo(tmp_path)
    pages = [f for i in range(2) for f in ServerBannerCheck().inspect(_page(f"/p{i}"))]
    repo.save_findings("old", pages)
    _verdict(repo, pages[0].fingerprint, "false_positive")
    _verdict(repo, pages[1].fingerprint, "confirmed")
    (banner,) = normalize(pages)
    repo.save_findings("new", [banner])
    assert repo.get_triage_map([banner.fingerprint])[banner.fingerprint]["status"] == "new"


def test_a_revealed_sibling_does_not_inherit_the_verdict_of_the_one_that_hid_it(tmp_path) -> None:  # type: ignore[no-untyped-def]
    repo = _repo(tmp_path)
    old_apache = _component("Apache", "2.4.29", conf=0.9)
    repo.save_findings("old", [old_apache])
    _verdict(repo, old_apache.fingerprint, "false_positive")
    apache, php = normalize([old_apache, _component("PHP", "7.2.1", conf=0.8)])
    repo.save_findings("new", [apache, php])
    tm = repo.get_triage_map([apache.fingerprint, php.fingerprint])
    assert tm[apache.fingerprint]["status"] == "false_positive"
    assert tm[php.fingerprint]["status"] == "new"


def test_reloaded_findings_keep_their_new_fingerprint(tmp_path) -> None:  # type: ignore[no-untyped-def]
    repo = _repo(tmp_path)
    out = normalize([_component("Apache", "2.4.29"), _component("PHP", "7.2.1")])
    repo.save_findings("new", out)
    assert {f.fingerprint for f in repo.get_findings("new")} == {f.fingerprint for f in out}


def test_a_diff_against_an_older_per_page_scan_is_not_fixed_plus_new() -> None:
    old_shape = [f for i in range(4) for f in SecurityHeadersCheck().inspect(_page(f"/p{i}"))]
    current = normalize(old_shape)
    diff = compute_diff(old_shape, current, current_scan_id="c", baseline_scan_id="b")
    assert diff.fixed == [] and diff.new == [] and len(diff.unchanged) == len(current)


# ------------------------------------------------------------------ suppression
def test_suppression_rules_follow_a_host_level_finding() -> None:
    pages = [f for p in ("/a/1", "/b/2") for f in ServerBannerCheck().inspect(_page(p))]
    (banner,) = normalize(pages)
    # A rule made from the host-level finding covers the host, so it matches next scan.
    rule = shape_for(banner.check_id, banner.target_url, banner.param, banner.location)
    assert rule.path_pattern == "*" and matches(rule, banner)
    # A rule written before host-level reporting, for one kind of page, does not hide
    # the condition where it was never written for; one covering every page does.
    def old_rule(path: str) -> RuleShape:
        return RuleShape(check_id=banner.check_id, host="app.example.com",
                         path_pattern=path, param=None, location="header")

    narrow = old_rule(path_pattern(pages[0].target_url))
    assert matches(narrow, pages[0]) and not matches(narrow, banner)
    one_shape = [f for p in ("/a/1", "/a/2") for f in ServerBannerCheck().inspect(_page(p))]
    (same,) = normalize(one_shape)
    assert matches(old_rule("/a/{id}"), same)


# ---------------------------------------------------------------- the engine
class _Site:
    async def send(self, probe: ProbeRequest) -> ProbeResult:
        return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, dict(_HTML),
                                                  "<html><body>ok</body></html>", 1.0))


async def test_a_26_page_crawl_reports_each_site_wide_condition_once() -> None:
    engine = LocalDetectionEngine(active_checks=[],
                                  passive_checks=[SecurityHeadersCheck(), ServerBannerCheck()])
    endpoints = [f"{HOST}/page/{i}" for i in range(26)]
    findings = await engine.run(_Site(), [], endpoints)
    banners = [f for f in findings if f.check_id == "server-version-disclosure"]
    headers = [f for f in findings if f.check_id == "security-headers"]
    assert len(banners) == 1 and banners[0].evidence["affected_url_count"] == 26
    assert 1 < len(headers) <= 7  # one per missing header, not 26
    assert {f.target_url for f in findings} == {f"{HOST}/"}


# ------------------------------------------------------- cross-scan issue views
def _state_with(scans: dict[str, list[Finding]]):  # type: ignore[no-untyped-def]
    from api.state import AppState

    st = AppState(audit_path=None)
    for i, (sid, findings) in enumerate(scans.items()):
        st.repo.create_scan({"id": sid, "seed_url": f"{HOST}/", "target": "app.example.com",
                             "status": "completed", "result": {},
                             "created_at": datetime(2026, 10, 1 + i, tzinfo=UTC)})
        st.repo.save_findings(sid, findings)
    return st


def test_an_older_per_page_scan_shows_as_one_issue_with_its_verdict() -> None:
    """Before the next scan carries verdicts over, the issue list must not show the
    old per-page instances as many open issues, and must keep what was decided."""
    from detection.aggregation import find_fingerprint

    pages = [f for i in range(5) for f in ServerBannerCheck().inspect(_page(f"/p{i}"))]
    st = _state_with({"old": pages})
    for p in pages:
        _verdict(st.repo, p.fingerprint, "accepted_risk")
    issues = [i for i in st.list_issues() if i["check_id"] == "server-version-disclosure"]
    assert len(issues) == 1 and issues[0]["status"] == "accepted_risk"
    # Drill-down by the issue's fingerprint still finds it in the old scan.
    assert find_fingerprint(st.repo.get_findings("old"), issues[0]["fingerprint"]) is not None


def test_old_and_new_scans_of_one_condition_are_one_issue() -> None:
    pages = [f for i in range(3) for f in ServerBannerCheck().inspect(_page(f"/p{i}"))]
    st = _state_with({"old": pages, "new": normalize(pages)})
    issues = [i for i in st.list_issues() if i["check_id"] == "server-version-disclosure"]
    assert len(issues) == 1 and set(issues[0]["scan_ids"]) == {"old", "new"}


def test_a_phpinfo_page_is_one_finding_though_two_checks_report_it() -> None:
    url = "https://app.example.com/phpinfo.php"
    probe = Finding(check_id="sensitive-file-exposure", title="phpinfo() page exposed",
                    severity=Severity.MEDIUM, confidence=0.9, cwe="CWE-538",
                    target_url=url, location="path")
    passive = Finding(check_id="phpinfo-disclosure", title="PHP information disclosure",
                      severity=Severity.MEDIUM, confidence=0.9, cwe="CWE-200",
                      target_url=url, location="body")
    assert [f.check_id for f in normalize([probe, passive])] == ["phpinfo-disclosure"]
    # Found by the probe alone (the crawl never fetched the page), it is kept.
    assert [f.check_id for f in normalize([probe])] == ["sensitive-file-exposure"]
