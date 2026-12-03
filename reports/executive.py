"""The executive brief — a one-page management summary written from templates.

The technical report answers "what exactly is wrong, and how do I reproduce it?".
A manager, a client sponsor or an auditor asks different questions: how bad is it,
what could actually happen, what changed since last time, what must be done first
and by when, and what did this test *not* look at. This module answers those from
the scan's own data, in plain language, without a language model:

* **Bottom line** — one sentence: the posture and the single most important thing.
* **What we found** — findings grouped into business-impact categories ("Database
  injection: an attacker could read or change the data the application stores"),
  not 40 rows of check ids.
* **Since the last scan** — fixed, new and returned issues, from the scan diff.
* **What to do first** — work items grouped by check, ranked by the deterministic
  priority score (:mod:`reports.prioritize`), each with its SLA due date.
* **What this scan did not cover** — the coverage warnings, a logged-out-only scan,
  an early stop. A clean summary that hides an untested area is worse than none.

Every number traces to the technical report; every sentence comes from a fixed
template, so the same scan always produces the same brief. Findings a person has
already triaged as false positive, accepted risk or fixed are left out of the counts
(and the brief says how many were).
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html import escape
from typing import Any

from detection import Finding
from detection.provenance import needs_manual_check

from .completeness import SESSION_LOST_MARKER, SESSION_LOST_REASON, inputs_tested_phrase
from .model import ScanReport
from .prioritize import prioritize

_SEV_ORDER = ("critical", "high", "medium", "low", "info")
_SEV_RANK = {s: i for i, s in enumerate(_SEV_ORDER)}


# ------------------------------------------------------------- categories
@dataclass(frozen=True)
class _Category:
    key: str
    title: str
    impact: str


_CATEGORIES: dict[str, _Category] = {c.key: c for c in (
    _Category("code-exec", "Remote code execution",
              "An attacker could run their own code on the server — the most serious class: "
              "control of the application and often of the machine it runs on."),
    _Category("injection", "Database and query injection",
              "An attacker could read or change the data the application stores — customer "
              "records, credentials, orders."),
    _Category("access", "Broken access control",
              "Users could see or change records that belong to other users, or reach "
              "functions meant for administrators."),
    _Category("auth", "Weak login and session security",
              "Accounts are easier to take over — by guessing passwords, reusing sessions or "
              "forging tokens."),
    _Category("xss", "Cross-site scripting",
              "An attacker could run script in visitors' browsers to steal sessions, show fake "
              "login forms or alter pages."),
    _Category("file-read", "Server file disclosure",
              "An attacker could read files from the server, such as configuration files that "
              "hold passwords and keys."),
    _Category("ssrf", "Server-side request forgery",
              "An attacker could make the server fetch internal addresses — cloud metadata, "
              "admin panels — that should never be reachable from outside."),
    _Category("csrf", "Cross-site request forgery",
              "A malicious page could make a logged-in user perform actions on this site "
              "without meaning to."),
    _Category("business-logic", "Business logic",
              "Prices, quantities, single-use codes or workflow steps can be manipulated, which "
              "can mean direct financial loss."),
    _Category("components", "Software with known vulnerabilities",
              "Parts of the site run versions with publicly documented vulnerabilities; "
              "attackers scan the internet for exactly these."),
    _Category("takeover", "Subdomain takeover",
              "A subdomain points at a service nobody controls; an attacker could claim it and "
              "publish content under your name."),
    _Category("cloud", "Exposed cloud storage",
              "Storage buckets linked from the site can be listed or read by anyone."),
    _Category("redirect", "Phishing through your domain",
              "Links on your own domain can forward visitors to an attacker's site, which "
              "makes phishing far more convincing."),
    _Category("request", "Request handling flaws",
              "Crafted requests can poison caches, forge password-reset links or inject "
              "headers."),
    _Category("ai", "AI feature misuse",
              "The application's AI feature can be steered by what users send it — made to "
              "ignore its task, reveal its instructions, or emit content that runs in other "
              "users' browsers."),
    _Category("transport", "Encryption in transit",
              "Traffic between visitors and the site could be read or altered on the network."),
    _Category("email", "Email spoofing",
              "Others can send email that appears to come from your domain."),
    _Category("exposure", "Information exposure",
              "The application reveals internal details — files, error traces, versions, "
              "interfaces — that help an attacker plan an attack."),
    _Category("availability", "Abuse and availability",
              "Endpoints accept unlimited or oversized requests, which invites brute force, "
              "scraping and denial of service."),
    _Category("network", "Exposed network services",
              "Services other than the website are reachable from the internet."),
    _Category("hardening", "Missing defensive hardening",
              "Browser and server defences are not switched on, so other weaknesses are "
              "easier to exploit. Usually quick to fix."),
    _Category("other", "Other weaknesses", "Weaknesses outside the categories above."),
)}

_CATEGORY_BY_CHECK: dict[str, str] = {}
for _key, _checks in {
    "code-exec": ("command-injection", "command-injection-oob", "ssti", "php-code-injection",
                  "js-code-injection", "insecure-deserialization-active",
                  "remote-file-inclusion", "file-upload", "http-request-smuggling"),
    "injection": ("sql-injection", "sql-injection-oob", "graphql-injection", "nosql-injection",
                  "ldap-injection", "xpath-injection"),
    "access": ("idor-bola", "authorization-bypass", "vertical-privilege-escalation",
               "mass-assignment", "api-auth-not-enforced", "api-read-only-field-writable",
               "auth-coverage-differential", "api-version-sibling-reachable"),
    "auth": ("default-credentials", "weak-lockout", "otp-no-rate-limit", "password-reset-abuse",
             "password-reset-enumeration", "password-reset-host-header",
             "password-reset-rate-limit", "password-reset-timing",
             "password-reset-token-quality", "weak-password-policy", "registration-weaknesses",
             "user-enumeration", "jwt-weakness", "jwt-signature-not-verified", "session-fixation",
             "logout-not-invalidated", "session-hygiene", "session-token-quality",
             "session-token-entropy", "session-token-expiry", "persistent-session-cookie"),
    "xss": ("reflected-xss", "stored-xss", "dom-xss", "css-injection", "aspx-cookieless-xss",
            "postmessage-no-origin-validation"),
    "file-read": ("path-traversal", "xxe"),
    # dns-rebinding is the Host-header check's finding (the app answers any Host), not
    # the server fetching an address: it sat here and read as server-side request
    # forgery in reports.
    "ssrf": ("ssrf",),
    "csrf": ("missing-csrf-token", "static-csrf-token", "websocket-no-origin-validation"),
    "business-logic": ("business-logic-numeric-tampering", "business-logic-single-use-reuse"),
    "components": ("known-vulnerable-component", "network-vulnerable-service"),
    "takeover": ("subdomain-takeover",),
    "cloud": ("cloud-storage-exposure",),
    "redirect": ("open-redirect",),
    "ai": ("llm-prompt-injection", "llm-output-handling", "llm-system-prompt-leak"),
    "request": ("crlf-injection", "host-header-validation", "dns-rebinding",
                "web-cache-poisoning", "http-parameter-pollution", "mail-header-injection"),
    "transport": ("insecure-transport", "tls-configuration", "tls-untrusted-certificate",
                  "websocket-cleartext", "mobile-cleartext-traffic"),
    "exposure": ("sensitive-file-exposure", "sensitive-data-exposure", "secret-in-url",
                 "phpinfo-disclosure", "api-docs-exposure", "admin-interface-exposure",
                 "graphql-introspection", "graphql-field-suggestion", "error-message-disclosure",
                 "path-disclosure",
                 "internal-ip-disclosure", "html-comment-disclosure",
                 "server-version-disclosure", "sensitive-data-in-client-storage",
                 "excessive-data-exposure", "robots-disclosure", "directory-listing",
                 "api-server-error", "insecure-deserialization-exposure",
                 "mobile-backend-endpoints", "sensitive-response-cacheable",
                 # The dependency check's own id. Its findings carry
                 # sensitive-file-exposure and known-vulnerable-component; the id is
                 # filed here so a finding that ever carried it would be an exposure.
                 "dependency-analysis"),
    "availability": ("missing-rate-limiting", "unbounded-page-size", "malformed-input-handling",
                     "graphql-no-depth-limit", "graphql-batching"),
    "network": ("exposed-service",),
    # The ids findings carry, not the classes that emit them: CSP and SRI findings
    # are csp-unsafe-inline / missing-sri-script etc., which fell into "other".
    "hardening": ("security-headers", "insecure-cookie", "csp-unsafe-inline",
                  "csp-unsafe-eval", "csp-arbitrary-source", "csp-base-uri",
                  "csp-frame-ancestors", "missing-sri-script", "missing-sri-stylesheet",
                  "server-config", "dangerous-http-methods",
                  "cors-misconfiguration", "flash-content-present",
                  "permissive-cross-domain-policy",
                  "http-trace-enabled", "security-txt-missing", "mobile-weak-crypto"),
}.items():
    for _check in _checks:
        _CATEGORY_BY_CHECK[_check] = _key


def category_for(check_id: str) -> _Category:
    """The business-impact category of a check id (``other`` when unmapped)."""
    if check_id.startswith("email-"):
        return _CATEGORIES["email"]
    return _CATEGORIES[_CATEGORY_BY_CHECK.get(check_id, "other")]


# ------------------------------------------------------------------ model
@dataclass(frozen=True)
class CategoryLine:
    key: str
    title: str
    impact: str
    count: int
    worst: str
    verified: int


@dataclass(frozen=True)
class Action:
    """One unit of remediation work: every open finding of one check."""

    check_id: str
    title: str
    severity: str
    count: int
    priority: float
    band: str
    #: Up to three affected locations ("GET /search · q").
    where: list[str]
    #: What to do, from the finding's remediation (first sentence).
    what: str
    #: SLA due date for the most urgent instance, ISO date, or None.
    due: str | None
    overdue: bool
    reasons: list[str]


@dataclass(frozen=True)
class ExecutiveBrief:
    target: str
    scan_id: str
    generated_at: str
    #: critical | high | medium | low | clean | incomplete (nothing open, but the scan
    #: did not finish, so that is not a clean result)
    posture: str
    posture_label: str
    headline: str
    overview: list[str]
    categories: list[CategoryLine]
    actions: list[Action]
    change: str | None
    not_covered: list[str]
    owasp: list[str]
    counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target, "scan_id": self.scan_id, "generated_at": self.generated_at,
            "posture": self.posture, "posture_label": self.posture_label,
            "headline": self.headline, "overview": list(self.overview),
            "categories": [vars(c) for c in self.categories],
            "actions": [vars(a) for a in self.actions],
            "change": self.change, "not_covered": list(self.not_covered),
            "owasp": list(self.owasp), "counts": dict(self.counts),
        }


# ---------------------------------------------------------------- helpers
def _n(count: int, singular: str, plural: str | None = None) -> str:
    return f"{count} {singular if count == 1 else (plural or singular + 's')}"


def _join(items: list[str]) -> str:
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _first_sentence(text: str, limit: int = 160) -> str:
    text = " ".join((text or "").split())
    if not text:
        return ""
    for end in (". ", "; "):
        if end in text:
            text = text.split(end, 1)[0] + "."
            break
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


#: Priority factors every action shares (its severity has a badge; verified and
#: reachability are stated once for the whole scan). Only what sets an action apart
#: is listed next to it.
_COMMON_FACTORS = ("CVSS", "severity", "verified (reproducible", "reachable without",
                   "requires a valid login")


def _distinguishing(factor: str) -> bool:
    return not any(c in factor for c in _COMMON_FACTORS)


def _where(f: Finding) -> str:
    from urllib.parse import urlsplit

    path = urlsplit(f.target_url).path or "/"
    return f"{f.method} {path}" + (f" · {f.param}" if f.param else "")


def _aware(dt: Any) -> datetime | None:
    if isinstance(dt, datetime):
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    if isinstance(dt, str):
        try:
            parsed = datetime.fromisoformat(dt)
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None


_POSTURE_LABEL = {
    "critical": "Critical risk", "high": "High risk", "medium": "Moderate risk",
    "low": "Low risk", "clean": "No issues confirmed",
    "incomplete": "Incomplete scan",
}


# ------------------------------------------------------------------ build
_needs_check = needs_manual_check


def build_brief(report: ScanReport, *, now: datetime | None = None) -> ExecutiveBrief:
    """The executive brief for one scan. Pure: same report in, same brief out (bar
    ``now``, which only decides whether an SLA date is already past)."""
    from integrations.sla import due_date

    now = now or report.generated_at or datetime.now(UTC)
    stats = report.stats or {}
    target = report.target or report.seed_url
    triage = report.triage or {}

    # One representative per fingerprint; drop what triage has closed, by the same
    # rule as the technical report (reports/triage.py), so the two totals agree.
    by_fp: dict[str, Finding] = {}
    for f in report.findings:
        by_fp.setdefault(f.fingerprint, f)
    closed = {fp for fp, f in by_fp.items() if report.closed_status(f) is not None}
    # A note (coverage, security.txt, a version banner) is no issue to fix: it never
    # leads, sets the posture or counts as an open issue (report-claims R9, R10, R14).
    notes = [f for fp, f in by_fp.items() if fp not in closed and f.kind == "note"]
    open_findings = [f for fp, f in by_fp.items() if fp not in closed and f.kind != "note"]
    sev_counts = Counter(str(f.severity) for f in open_findings)
    total = len(open_findings)
    # The posture and the headline rest on what is settled: an inferred finding is
    # named beside them, as something to confirm, and never sets them. Twenty
    # inferred LDAP findings made a FastAPI app "High risk"; all were false.
    settled = [f for f in open_findings if not _needs_check(f)]
    settled_counts = Counter(str(f.severity) for f in settled)
    unsettled_counts = Counter(str(f.severity) for f in open_findings if _needs_check(f))
    worst = next((s for s in _SEV_ORDER[:4] if settled_counts.get(s)), None)
    done = report.completeness
    posture = worst or ("clean" if done.complete else "incomplete")
    posture_label = _POSTURE_LABEL[posture]
    worse_unsettled = [s for s in _SEV_ORDER[:4] if unsettled_counts.get(s)
                       and _SEV_RANK[s] < _SEV_RANK.get(posture, 9)]
    if worse_unsettled:
        top = worse_unsettled[0]
        posture_label += (f" ({_n(unsettled_counts[top], top + ' finding')} to confirm)")

    # ---- categories
    grouped: dict[str, list[Finding]] = {}
    for f in open_findings:
        grouped.setdefault(category_for(f.check_id).key, []).append(f)
    categories = []
    for key, items in grouped.items():
        cat = _CATEGORIES[key]
        worst_sev = min((str(f.severity) for f in items), key=lambda s: _SEV_RANK.get(s, 9))
        categories.append(CategoryLine(
            key=key, title=cat.title, impact=cat.impact, count=len(items), worst=worst_sev,
            # Confirmed or observed: an inferred finding's signal reproduces too.
            verified=sum(1 for f in items if not _needs_check(f)),
        ))
    categories.sort(key=lambda c: (_SEV_RANK.get(c.worst, 9), -c.count, c.title))

    # ---- actions: one per check, ranked by the best priority among its instances
    # Claimed only when the scan recorded it: a result without the field says nothing.
    anonymous = "authenticated" in stats and not stats["authenticated"]
    by_check: dict[str, list[tuple[Finding, Any]]] = {}
    for f in open_findings:
        t = triage.get(f.fingerprint) or {}
        first_seen = _aware(t.get("first_seen")) or _aware(report.started_at) or now
        due = _aware(t.get("due_at")) or due_date(str(f.severity), first_seen)
        issue = {
            "severity": str(f.severity), "cvss_score": f.cvss_score, "verified": f.verified,
            "provenance": f.provenance,
            # Measured per finding when the scan signed in (detection/login_required.py).
            "requires_auth": (f.evidence or {}).get(
                "login_required", False if anonymous else None),
            "status": t.get("status", "new"),
            "sla_breached": bool(due and due < now),
            "age_days": (now - first_seen).days,
        }
        by_check.setdefault(f.check_id, []).append((f, (prioritize(issue), due)))
    actions: list[Action] = []
    for items in by_check.values():
        items.sort(key=lambda it: -it[1][0].score)
        top, (prio, _) = items[0]
        dues = [d for _, (_, d) in items if d is not None]
        soonest = min(dues) if dues else None
        actions.append(Action(
            check_id=top.check_id, title=top.title, severity=str(top.severity), count=len(items),
            priority=prio.score, band=prio.band,
            where=[_where(f) for f, _ in items[:3]],
            what=_first_sentence(top.remediation),
            due=soonest.date().isoformat() if soonest else None,
            overdue=bool(soonest and soonest < now),
            reasons=[r for r in prio.factors if _distinguishing(r)][:3],
        ))
    # Equal priority: the item that fixes more places goes first.
    actions.sort(key=lambda a: (-a.priority, _SEV_RANK.get(a.severity, 9), -a.count, a.title))
    settled_serious = {f.check_id for f in settled if str(f.severity) in ("critical", "high")}
    lead = next((a for a in actions if a.check_id in settled_serious), None)
    actions = actions[:5]

    # ---- headline
    serious = settled_counts.get("critical", 0) + settled_counts.get("high", 0)
    to_confirm = unsettled_counts.get("critical", 0) + unsettled_counts.get("high", 0)
    confirm_txt = (
        f" {_n(to_confirm, 'high-severity finding')} "
        f"{'was' if to_confirm == 1 else 'were'} inferred and "
        f"{'needs' if to_confirm == 1 else 'need'} a manual check before anyone acts on "
        f"{'it' if to_confirm == 1 else 'them'}." if to_confirm else ""
    )
    if total == 0 and not done.complete:
        headline = (f"The scan of {target} did not complete, so finding nothing does not mean "
                    "there is nothing to find.")
    elif total == 0:
        headline = (f"No exploitable weaknesses were confirmed on {target} in the areas this "
                    "scan tested.")
    elif serious and lead is not None:
        lead_cat = category_for(lead.check_id).title.lower()
        reach = " An attacker would not need an account to reach it." if anonymous else ""
        headline = (
            f"{target} has {_n(serious, 'serious weakness', 'serious weaknesses')} that should "
            f"be fixed now, led by {lead_cat} ({lead.where[0]}).{reach}{confirm_txt}"
        )
    else:
        lower = total - to_confirm
        top_cat = next((c.title.lower() for c in categories
                        if c.worst not in ("critical", "high")), None) or "configuration"
        rest = (f"; {_n(lower, 'lower-risk issue')} remain, mostly {top_cat}."
                if lower else ".")
        qualified = "confirmed " if to_confirm else ""
        headline = (f"{target} has no {qualified}critical or high-risk weaknesses"
                    f"{rest}{confirm_txt}")

    # ---- overview
    overview: list[str] = []
    tested = []
    if stats.get("pages_crawled") is not None:
        tested.append(_n(int(stats["pages_crawled"]), "page"))
    tested_inputs = inputs_tested_phrase(stats)
    if tested_inputs:
        tested.append(tested_inputs)
    when = _aware(report.finished_at) or _aware(report.started_at)
    when_txt = f" on {when:%d %B %Y}" if when else ""
    tested_txt = f" tested {_join(tested)}{when_txt} and" if tested else ""
    if total:
        breakdown = _join([f"{sev_counts[s]} {s}" for s in _SEV_ORDER if sev_counts.get(s)])
        overview.append(f"The scan{tested_txt} found {_n(total, 'open issue')}: {breakdown}.")
        # Settled: confirmed by a replay, or observed directly (the observation is the
        # issue: nothing to replay). An inferred finding, or a confirmable one whose
        # replay did not confirm it, needs a person to look (report-claims R5).
        rest = sum(1 for f in open_findings if _needs_check(f))
        if rest == 0:
            overview.append("Each one is confirmed or observed directly, with the "
                            "evidence recorded.")
        else:
            overview.append(
                f"{total - rest} of {total} are confirmed or observed directly; {rest} "
                f"{'needs' if rest == 1 else 'need'} a short manual check before anyone acts "
                f"on {'it' if rest == 1 else 'them'}."
            )
    elif done.complete:
        overview.append(f"The scan{tested_txt} found no open issues.")
    else:
        overview.append(f"The scan{tested_txt} found no open issues in what it reached "
                        "before it ended.")
    if closed:
        overview.append(
            f"{_n(len(closed), 'further finding')} already triaged as false positive, accepted "
            "risk or fixed are not counted here."
        )
    if notes:
        overview.append(
            f"{_n(len(notes), 'informational note')}, which carry no risk on their own, "
            "are listed in the technical report."
        )

    # ---- change since the last scan
    change: str | None = None
    diff = report.diff
    if diff is not None and diff.has_baseline:
        bits = []
        if diff.fixed:
            bits.append(f"{_n(len(diff.fixed), 'issue')} fixed")
        if diff.new:
            bits.append(f"{len(diff.new)} new")
        if diff.regressed:
            bits.append(f"{len(diff.regressed)} came back after being closed")
        if diff.severity_increased:
            bits.append(f"{len(diff.severity_increased)} rated more severe")
        if diff.not_retested:
            # Absent now, but this scan stopped before it could check them: neither
            # fixed nor unchanged (report-claims R34).
            bits.append(f"{len(diff.not_retested)} not re-tested because this scan did not "
                        "finish")
        change = ("Since the previous scan: " + _join(bits) + ".") if bits else (
            "Nothing changed since the previous scan.")

    # ---- what was not covered
    not_covered: list[str] = []
    if not done.complete:
        not_covered.append(done.reason)
    if stats.get("waf_challenge"):
        not_covered.append(f"A {stats['waf_challenge']} bot challenge blocked the scanner; the "
                           "application behind it was not tested.")
    if anonymous:
        not_covered.append("Only the logged-out part of the site was tested; pages behind a "
                           "login were not.")
    warnings = [str(w) for w in stats.get("coverage_warnings") or []]
    # The completeness line already says it when the session was lost.
    said_lost = done.reason.startswith(SESSION_LOST_REASON)
    warnings = [w for w in warnings if not (said_lost and SESSION_LOST_MARKER in w.lower())]
    not_covered.extend(_first_sentence(w, 200) for w in warnings[:3])
    if len(warnings) > 3:
        not_covered.append(f"…and {_n(len(warnings) - 3, 'further coverage limit')}, listed "
                           "in the technical report.")

    owasp = [o for o, _ in Counter(f.owasp for f in open_findings if f.owasp).most_common()]

    return ExecutiveBrief(
        target=target, scan_id=report.scan_id,
        generated_at=(report.generated_at or now).isoformat(),
        posture=posture, posture_label=posture_label, headline=headline,
        overview=overview, categories=categories, actions=actions, change=change,
        not_covered=not_covered, owasp=owasp,
        counts={"open": total, "closed": len(closed), "notes": len(notes),
                **{s: sev_counts.get(s, 0) for s in _SEV_ORDER}},
    )


# ------------------------------------------------------------------- html
_POSTURE_COLOR = {"critical": "#b42318", "high": "#c4320a", "medium": "#a15c07",
                  "low": "#175cd3", "clean": "#067647", "incomplete": "#5d5d68"}

_CSS = """
:root{--ink:#17171c; --ink-2:#4a4a55; --muted:#6b6b76; --line:#e4e4ea; --bg:#ffffff;
  --panel:#f7f7f9;}
@media (prefers-color-scheme: dark){:root{--ink:#f1f1f4; --ink-2:#c4c4cc; --muted:#9a9aa6;
  --line:#2c2c35; --bg:#111116; --panel:#1a1a21;}}
*{box-sizing:border-box}
body{margin:0; background:var(--bg); color:var(--ink);
  font:14px/1.55 Inter,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;}
.wrap{max-width:820px; margin:0 auto; padding:32px 24px 40px;}
.top{display:flex; justify-content:space-between; gap:16px; align-items:flex-start;
  border-bottom:1px solid var(--line); padding-bottom:16px;}
.top img{max-height:40px; max-width:180px;}
.kicker{font-size:11px; letter-spacing:.08em; text-transform:uppercase; color:var(--muted);
  font-weight:700;}
h1{font-size:24px; line-height:1.25; margin:4px 0 2px;}
.sub{color:var(--muted); font-size:12.5px;}
.bottom{display:flex; gap:16px; align-items:stretch; margin:22px 0 6px;}
.posture{color:#fff; border-radius:10px; padding:12px 16px; min-width:150px;}
.posture b{display:block; font-size:18px;}
.posture span{font-size:11px; text-transform:uppercase; letter-spacing:.06em; opacity:.85;}
.headline{font-size:16.5px; font-weight:600; line-height:1.45; align-self:center;}
h2{font-size:12px; letter-spacing:.07em; text-transform:uppercase; color:var(--muted);
  margin:26px 0 8px;}
p{margin:6px 0;}
table{width:100%; border-collapse:collapse;}
th{text-align:left; font-size:11.5px; color:var(--muted); font-weight:600;
  border-bottom:1px solid var(--line); padding:6px 8px;}
td{padding:8px; border-bottom:1px solid var(--line); vertical-align:top;}
td.n{text-align:right; white-space:nowrap; width:1%;}
.sev{display:inline-block; font-size:10.5px; font-weight:700; text-transform:uppercase;
  padding:1px 7px; border-radius:999px; color:#fff;}
.imp{color:var(--ink-2); font-size:13px;}
ol{padding-left:20px; margin:6px 0;}
ol li{margin:0 0 12px;}
.act{font-weight:600;}
.meta{color:var(--muted); font-size:12.5px;}
.over{color:#b42318; font-weight:600;}
.box{background:var(--panel); border:1px solid var(--line); border-radius:10px;
  padding:10px 14px;}
.box ul{margin:4px 0; padding-left:18px;}
.foot{margin-top:28px; color:var(--muted); font-size:11.5px; border-top:1px solid var(--line);
  padding-top:10px;}
@media print{.wrap{padding:0;} body{font-size:12.5px;}}
@media (max-width:600px){.bottom{flex-direction:column;} .top{flex-direction:column;}}
"""

_SEV_COLOR = {"critical": "#b42318", "high": "#c4320a", "medium": "#a15c07",
              "low": "#175cd3", "info": "#5d5d68"}


def _sev(s: str) -> str:
    return f'<span class="sev" style="background:{_SEV_COLOR.get(s, "#5d5d68")}">{escape(s)}</span>'


def _human_date(iso: str) -> str:
    try:
        return f"{datetime.fromisoformat(iso):%d %b %Y}".lstrip("0")
    except ValueError:
        return iso


def _sla_text() -> str:
    from integrations.sla import DEFAULT_SLA

    return ", ".join(f"{sev} {days} days" for sev, days in DEFAULT_SLA.items() if days)


def render_executive_html(report: ScanReport, brief: ExecutiveBrief | None = None) -> str:
    """A standalone, print-ready page (A4 fits one to two pages)."""
    b = brief or build_brief(report)
    logo = (f'<img src="{escape(report.org_logo_url)}" alt="">'
            if report.org_logo_url.startswith(("https://", "http://", "data:image/")) else "")
    prepared = (f" · prepared for {escape(report.prepared_for)}" if report.prepared_for else "")
    generated = _aware(b.generated_at)
    date_txt = f"{generated:%d %B %Y}" if generated else ""

    if b.categories:
        rows = "".join(
            f"<tr><td><b>{escape(c.title)}</b><div class='imp'>{escape(c.impact)}</div></td>"
            f"<td class='n'>{c.count}</td><td class='n'>{_sev(c.worst)}</td></tr>"
            for c in b.categories
        )
        found = (f"<table><tr><th>Area</th><th class='n'>Issues</th><th class='n'>Worst</th>"
                 f"</tr>{rows}</table>")
    else:
        found = "<p>No open issues.</p>"

    if b.actions:
        items = []
        for a in b.actions:
            count = f" — {a.count} places" if a.count > 1 else ""
            due = ""
            if a.due:
                when = escape(_human_date(a.due))
                due = (f' · <span class="over">overdue since {when}</span>' if a.overdue
                       else f" · due {when}")
            where = escape(", ".join(a.where)) + (" …" if a.count > len(a.where) else "")
            why = f" · {escape('; '.join(a.reasons))}" if a.reasons else ""
            what = f"<div>{escape(a.what)}</div>" if a.what else ""
            items.append(
                f"<li><div class='act'>{escape(a.title)}{count} {_sev(a.severity)}</div>{what}"
                f"<div class='meta'>{where} · priority {escape(a.band)}{due}{why}</div></li>"
            )
        actions = f"<ol>{''.join(items)}</ol>"
    else:
        actions = "<p>Nothing to do from this scan.</p>"

    change = f"<h2>Since the last scan</h2><p>{escape(b.change)}</p>" if b.change else ""
    gaps = (
        "<h2>What this scan did not cover</h2><div class='box'><ul>"
        + "".join(f"<li>{escape(x)}</li>" for x in b.not_covered) + "</ul></div>"
        if b.not_covered else ""
    )
    owasp = (f"<p class='meta'>OWASP Top 10 categories affected: {escape(', '.join(b.owasp))}."
             "</p>" if b.owasp else "")
    overview = "".join(f"<p>{escape(x)}</p>" for x in b.overview)
    color = _POSTURE_COLOR.get(b.posture, "#5d5d68")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Executive summary — {escape(b.target)}</title>
<style>{_CSS}</style></head><body><div class="wrap">
  <div class="top">
    <div>
      <div class="kicker">{escape(report.brand_name)} · Executive summary</div>
      <h1>{escape(b.target)}</h1>
      <div class="sub">{escape(date_txt)}{prepared} · scan {escape(b.scan_id)}</div>
    </div>
    {logo}
  </div>
  <div class="bottom">
    <div class="posture" style="background:{color}"><span>Overall</span>
      <b>{escape(b.posture_label)}</b></div>
    <div class="headline">{escape(b.headline)}</div>
  </div>
  {overview}
  <h2>What we found</h2>
  {found}
  {owasp}
  {change}
  <h2>What to do first</h2>
  {actions}
  {gaps}
  <div class="foot">Written from fixed templates over the scan's own data — every number
    here appears in the technical report for scan {escape(b.scan_id)}, which has the evidence,
    reproduction steps and fix snippets for each issue. Due dates follow the default
    remediation SLA ({escape(_sla_text())}) unless a due date was set during triage.</div>
</div></body></html>"""


__all__ = ["Action", "CategoryLine", "ExecutiveBrief", "build_brief", "category_for",
           "render_executive_html"]
