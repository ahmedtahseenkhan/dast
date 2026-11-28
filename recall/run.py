"""Scan deliberately vulnerable applications and fail on any known vulnerability missed.

    python -m recall                 # scan every target, write RESULTS.md
    python -m recall --target dvwa   # one target
    python -m recall --rescore       # re-judge the last scans in out/ without rescanning

The mirror image of ``precision/``. There, every app is built correctly and any finding
at Medium or above is a false positive. Here, every target is a published, deliberately
vulnerable application whose vulnerabilities are documented, and each one listed in
``EXPECTED`` must be found — a scan that misses one fails the suite.

Each expectation was confirmed by hand against the running target before it was listed,
and names the check that should find it. Vulnerabilities the scanner is known not to
find yet are listed as ``GAPS`` with the reason; they never fail the suite, and the
results say when one starts being found so it can be promoted to ``EXPECTED``.

The targets are the dev stack's own containers (docker-compose.yml: ``dvwa`` on
27313). The scan runs in-process through the CLI with this checkout's code.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
OUT = ROOT / "out"


@dataclass(frozen=True)
class Expect:
    """One documented vulnerability: found when any finding from one of ``checks`` has
    a path matching ``path`` (``re.search``) and, when given, the parameter ``param``."""

    what: str
    checks: frozenset[str]
    path: str
    param: str | None = None
    note: str = ""
    #: A regex the finding's title, subject or evidence must contain — for a finding
    #: reported once for the host (a form on every page) rather than at its page.
    text: str | None = None

    def matches(self, finding: dict) -> bool:
        if finding.get("check_id") not in self.checks:
            return False
        if not re.search(self.path, urlsplit(finding.get("target_url") or "").path):
            return False
        if self.text is not None and not re.search(self.text, json.dumps(
                [finding.get("title"), finding.get("subject"), finding.get("evidence")],
                default=str)):
            return False
        return self.param is None or finding.get("param") == self.param


@dataclass(frozen=True)
class Target:
    name: str
    title: str
    base: str
    scan_args: tuple[str, ...]
    expected: tuple[Expect, ...]
    gaps: tuple[Expect, ...] = ()
    #: Findings this target must NOT produce: false positives found here once and
    #: fixed, kept so they cannot come back.
    must_not: tuple[Expect, ...] = ()
    min_pages: int = 10
    min_inputs: int = 10
    #: Whether the scan signs in. A target scanned as an anonymous visitor (Juice Shop)
    #: is not failed for "did not sign in".
    signs_in: bool = True
    extra: dict = field(default_factory=dict)


def _checks(*ids: str) -> frozenset[str]:
    return frozenset(ids)


_DVWA = "http://127.0.0.1:27313"
_JUICE = "http://127.0.0.1:27312"

TARGETS: tuple[Target, ...] = (
    Target(
        name="dvwa",
        title="DVWA 1.10 (security: low)",
        base=_DVWA + "/",
        scan_args=(
            "--login-url", _DVWA + "/login.php", "--verify-url", _DVWA + "/index.php",
            "--username", "admin", "--password", "password",
            "--username-field", "username", "--password-field", "password",
            "--csrf-field", "user_token", "--login-extra", "Login=Login",
            "--login-cookie", "security=low",
            # setup.php resets the database; security.php changes the level under test.
            "--exclude-path", r"^/setup\.php", "--exclude-path", r"^/security\.php",
            "--exclude-path", r"^/logout\.php",
        ),
        expected=(
            Expect("SQL injection (sqli, id)", _checks("sql-injection"),
                   r"^/vulnerabilities/sqli/$", "id"),
            Expect("Blind SQL injection (sqli_blind, id)", _checks("sql-injection"),
                   r"^/vulnerabilities/sqli_blind/$", "id",
                   "Missed until 2026-11-28: the time payload only slept on a matching row."),
            Expect("SQL injection in the brute-force login (username)", _checks("sql-injection"),
                   r"^/vulnerabilities/brute/$", "username"),
            Expect("Reflected XSS (xss_r, name)", _checks("reflected-xss"),
                   r"^/vulnerabilities/xss_r/$", "name"),
            Expect("Stored XSS (xss_s guestbook)", _checks("stored-xss"),
                   r"^/vulnerabilities/xss_s/$"),
            Expect("DOM XSS (xss_d, default)", _checks("dom-xss"), r"^/vulnerabilities/xss_d/$"),
            Expect("XSS through the CSP-bypass include (csp, include)", _checks("reflected-xss"),
                   r"^/vulnerabilities/csp/$", "include",
                   "The low level writes the value into <script src='...'> unescaped."),
            Expect("OS command injection (exec, ip)",
                   _checks("command-injection", "command-injection-oob"),
                   r"^/vulnerabilities/exec/$", "ip"),
            Expect("File inclusion (fi, page)",
                   _checks("path-traversal", "remote-file-inclusion"),
                   r"^/vulnerabilities/fi/$", "page"),
            Expect("Unrestricted file upload (upload)", _checks("file-upload"),
                   r"^/vulnerabilities/upload/$"),
            Expect("phpinfo() exposed", _checks("phpinfo-disclosure"), r"^/phpinfo\.php$"),
            Expect("Session fixation at sign-in", _checks("session-fixation"), r"^/login\.php$",
                   note="Verified by hand: the pre-login PHPSESSID stays valid and signed in."),
            Expect("Directory listing (/docs/)", _checks("directory-listing"), r"^/docs/$"),
            Expect("CSRF: the password change takes a GET with no token",
                   _checks("missing-csrf-token"), r"", text=r"GET .*password_new",
                   note="Missed until 2026-11-28: only POST forms were read."),
        ),
        gaps=(
            Expect("Weak session IDs: dvwaSession counts up by one",
                   _checks("session-token-entropy"), r"", "dvwaSession",
                   note="The cookie is issued only when the exercise's 'Generate' button is "
                        "pressed — a POST form with no named field, which the scan does not "
                        "submit (a button-only form is usually an action). Any session id the "
                        "scan is issued that counts up is reported (engine-level since "
                        "2026-11-28)."),
            Expect("Brute force: the login never locks", _checks("weak-lockout"),
                   r"^/vulnerabilities/brute/",
                   note="Lockout is a destructive check, off unless --allow-destructive."),
        ),
        must_not=(
            Expect("PHPSESSID reported as reused across sessions", _checks(
                "session-token-entropy"), r"", "PHPSESSID",
                "False until 2026-11-28: PHP sends the same Set-Cookie twice in one response, "
                "and both copies were counted as two sessions."),
        ),
        min_pages=20,
        min_inputs=40,
    ),
    Target(
        name="juice-shop",
        title="OWASP Juice Shop 20.4 (not signed in, browser crawl)",
        base=_JUICE + "/",
        scan_args=("--dynamic",),
        signs_in=False,
        expected=(
            Expect("SQL injection in product search (q)", _checks("sql-injection"),
                   r"^/rest/products/search$", "q",
                   "Confirmed by hand: q=xyz')) OR 1=1-- returns all 56 products."),
            Expect("DOM XSS (#/search, q)", _checks("dom-xss"), r"^/$"),
            Expect("Directory listing (/ftp/)", _checks("directory-listing"), r"^/ftp/$"),
            Expect("API documentation exposed (/api-docs)", _checks("api-docs-exposure"),
                   r"^/api-docs"),
            Expect("Wildcard Access-Control-Allow-Origin", _checks("cors-misconfiguration"),
                   r""),
            Expect("Open redirect past the allow-list (/redirect, to)", _checks("open-redirect"),
                   r"^/redirect$", "to",
                   "Missed until 2026-11-28: the allow-list only checks the URL contains an "
                   "allowed one; the scanner now builds the bypass from the observed value."),
            Expect("Prometheus metrics exposed (/metrics)", _checks("sensitive-file-exposure"),
                   r"^/metrics$",
                   note="Missed until 2026-11-28: the path was not among those requested."),
        ),
        gaps=(
            Expect("SQL injection in the JSON login (email)", _checks("sql-injection"),
                   r"^/rest/user/login$", "email",
                   note="Confirmed by hand (' or 1=1-- signs in as admin). A signed-out crawl "
                        "never submits the Angular login form, so the request is not seen; "
                        "an API definition or a browser login that submits it would."),
        ),
        min_pages=10,
        min_inputs=20,
    ),
)


def _scan(target: Target) -> dict:
    OUT.mkdir(exist_ok=True)
    report = OUT / f"{target.name}.json"
    db = OUT / f"{target.name}.db"
    db.unlink(missing_ok=True)
    cmd = [sys.executable, "-c", "from cli.main import main; raise SystemExit(main())",
           target.base, "--server", "", "--authorized-by", "recall-suite",
           "--profile", "deep", "--max-pages", "80", "--quiet", "--json", str(report),
           *target.scan_args]
    started = time.monotonic()
    env = {**__import__("os").environ, "DAST_DATABASE_URL": f"sqlite:///{db}"}
    proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, env=env)
    if not report.exists():
        return {"target": target, "error": (proc.stderr or proc.stdout)[-2000:]}
    return {"target": target, "report": json.loads(report.read_text()),
            "seconds": round(time.monotonic() - started)}


def _load(target: Target) -> dict:
    report = OUT / f"{target.name}.json"
    if not report.exists():
        return {"target": target, "error": f"no previous scan at {report}"}
    return {"target": target, "report": json.loads(report.read_text())}


def _judge(result: dict) -> dict:
    target: Target = result["target"]
    if "error" in result:
        return {**result, "ok": False, "problems": [f"scan failed: {result['error']}"],
                "found": [], "missed": list(target.expected), "gaps_found": []}
    stats = result["report"].get("stats") or {}
    findings = result["report"].get("findings") or []
    problems = []
    if target.signs_in and not stats.get("authenticated"):
        problems.append("the scan did not sign in")
    if stats.get("session_lost"):
        problems.append("the scan lost its session")
    if (stats.get("pages_crawled") or 0) < target.min_pages:
        problems.append(f"crawled {stats.get('pages_crawled')} page(s), need {target.min_pages}")
    if (stats.get("inputs_tested") or 0) < target.min_inputs:
        problems.append(f"tested {stats.get('inputs_tested')} input(s), need {target.min_inputs}")
    found = [e for e in target.expected if any(e.matches(f) for f in findings)]
    missed = [e for e in target.expected if e not in found]
    problems += [f"missed: {e.what}" for e in missed]
    gaps_found = [e for e in target.gaps if any(e.matches(f) for f in findings)]
    problems += [f"false finding is back: {e.what}" for e in target.must_not
                 if any(e.matches(f) for f in findings)]
    return {**result, "ok": not problems, "problems": problems, "found": found,
            "missed": missed, "gaps_found": gaps_found, "stats": stats}


def _results(judged: list[dict]) -> str:
    lines = ["# NovaScan recall suite", "",
             "Each target is a published, deliberately vulnerable application. Every "
             "vulnerability listed as expected was confirmed by hand on the running target "
             "and must be found; a known gap is listed with its reason and never fails the "
             "suite.", "", f"_Generated {time.strftime('%Y-%m-%d')}._", "",
             "| Target | Pages | Inputs | Expected found | Known gaps | Result |",
             "|---|--:|--:|--:|--:|---|"]
    for j in judged:
        t: Target = j["target"]
        st = j.get("stats") or {}
        lines.append(f"| {t.title} | {st.get('pages_crawled', '—')} | "
                     f"{st.get('inputs_tested', '—')} | {len(j['found'])}/{len(t.expected)} | "
                     f"{len(t.gaps)} | {'pass' if j['ok'] else '**FAIL**'} |")
    for j in judged:
        t = j["target"]
        lines += ["", f"## {t.title}", ""]
        lines += [f"- **{p}**" for p in j["problems"]]
        lines += [f"- found: {e.what}" for e in j["found"]]
        for e in t.gaps:
            now = " — **now found: promote it to expected**" if e in j["gaps_found"] else ""
            lines.append(f"- known gap: {e.what}. {e.note}{now}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m recall")
    parser.add_argument("--target", action="append", choices=[t.name for t in TARGETS])
    parser.add_argument("--rescore", action="store_true",
                        help="Judge the last scans in out/ again without rescanning.")
    parser.add_argument("-o", "--output", default=None)
    args = parser.parse_args(argv)
    targets = [t for t in TARGETS if not args.target or t.name in args.target]
    judged = [_judge(_load(t) if args.rescore else _scan(t)) for t in targets]
    output = args.output or str(ROOT / "RESULTS.md" if len(targets) == len(TARGETS)
                                else OUT / f"RESULTS-{'-'.join(t.name for t in targets)}.md")
    OUT.mkdir(exist_ok=True)
    Path(output).write_text(_results(judged))
    for j in judged:
        print(f"{j['target'].name:8} {'pass' if j['ok'] else 'FAIL'}")
        for p in j["problems"]:
            print(f"    {p}")
    return 0 if all(j["ok"] for j in judged) else 1


if __name__ == "__main__":
    raise SystemExit(main())
