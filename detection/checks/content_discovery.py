"""Site check: administrative-interface and interesting-path discovery (CWE-200).

The crawler only finds pages that are *linked*; admin consoles, management endpoints,
and leftover tooling usually are not. This probes a small, curated, bounded wordlist
of well-known administrative paths off the host root and reports the ones that are
reachable — flagging those that present a login form (a real admin interface) versus
a bare 200.

Deliberately bounded and high-precision: a fixed short list (not a fuzzing tier), and
a path counts only when it clearly exists — a 200 whose body is not the site's soft-404,
or an auth challenge (401/403) that the site does *not* return for every path. A host
behind a WAF, or one that answers 403 to anything it does not serve, is baselined first:
a 403 that a random path also gets says nothing about the admin path, so it is dropped
rather than reported as "reachable". The per-host rate limit paces the probes.

Three outcomes are reported, and the title says which — a 200 admin login, a 200 page,
and a locked-down 401/403 are different security stories:

* "Administrative login interface exposed"     — a login form answered (LOW);
* "Administrative path reachable"              — a real 200 page (INFO);
* "Administrative path present (access restricted)" — 401/403, exists but denied (INFO).
"""

from __future__ import annotations

from urllib.parse import urljoin, urlsplit

from scanner.transport import Prober, ProbeRequest

from ..cvss import INFO_DISCLOSURE
from ..engine import Finding, Severity
from ._login_probe import response_shows_login_form
from .base import SiteCheck

# Curated: admin consoles, management UIs, and tooling that should not be exposed.
_ADMIN_PATHS: tuple[str, ...] = (
    "admin", "admin/", "administrator", "administrator/", "admin/login", "admin.php",
    "wp-admin/", "wp-login.php", "manage", "manager", "management", "console",
    "dashboard", "phpmyadmin/", "pma/", "adminer.php", "cpanel", "webadmin",
    "user/login", "login", "auth/login", "controlpanel", "admin/index.php",
    "system", "backend", "portal", "cms",
)


class ContentDiscoveryCheck(SiteCheck):
    check_id = "admin-interface-exposure"
    name = "Administrative interface discovery"
    cwe = "CWE-200"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.LOW
    cvss = INFO_DISCLOSURE

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del endpoints
        parts = urlsplit(base_url)
        root = f"{parts.scheme}://{parts.netloc}/"

        # Learn the soft-404 shape so a catch-all 200 site does not light up every path,
        # and whether the site answers 401/403 to *anything* (WAF / deny-all), in which
        # case a 403 on an admin path is not evidence the path exists.
        soft404, blanket_denied = await self._baseline(root, prober)

        findings: list[Finding] = []
        seen_paths: set[str] = set()
        for rel in _ADMIN_PATHS:
            url = urljoin(root, rel)
            res = await prober.send(ProbeRequest("GET", url))
            if not res.ok or res.transaction is None:
                continue
            tx = res.transaction
            status = tx.status_code
            is_login = response_shows_login_form(tx)
            exists = (
                (status in (401, 403) and not blanket_denied)
                or is_login
                or (status == 200 and self._distinct_from_soft404(tx.text, soft404))
            )
            if not exists:
                continue
            norm = rel.rstrip("/")
            if norm in seen_paths:
                continue
            seen_paths.add(norm)
            findings.append(self._finding(url, rel, status, is_login))
            if len(findings) >= 12:  # bound the report even on a wide-open host
                break
        return findings

    @staticmethod
    async def _baseline(root: str, prober: Prober) -> tuple[int | None, bool]:
        """How the site answers a definitely-absent path: (soft-404 body length or
        None if it 404s cleanly, whether it answers 401/403 to anything)."""
        probe = urljoin(root, "dast-nope-" + "x" * 12)
        res = await prober.send(ProbeRequest("GET", probe))
        if not res.ok or res.transaction is None:
            return None, False
        status = res.transaction.status_code
        if status == 200:
            return len(res.transaction.text or ""), False
        return None, status in (401, 403)

    @staticmethod
    def _distinct_from_soft404(body: str, soft404_len: int | None) -> bool:
        if soft404_len is None:
            return True  # the site returns real 404s, so a 200 here is a real page
        # A page materially different in size from the soft-404 template is real.
        return abs(len(body or "") - soft404_len) / max(soft404_len, 1) > 0.2

    def _finding(self, url: str, rel: str, status: int, is_login: bool) -> Finding:
        restricted = status in (401, 403) and not is_login
        if is_login:
            title, detail, confidence = (
                "Administrative login interface exposed", "presents a login form", 0.7
            )
        elif restricted:
            title, detail, confidence = (
                "Administrative path present (access restricted)",
                f"exists but denies access ({status}) — locked down, not exposed",
                0.4,
            )
        else:
            title, detail, confidence = (
                "Administrative path reachable", f"responds ({status})", 0.5
            )
        return Finding(
            check_id=self.check_id,
            title=title,
            severity=Severity.LOW if is_login else Severity.INFO,
            confidence=confidence,
            cwe=self.cwe,
            cvss=INFO_DISCLOSURE,
            target_url=url,
            location="path",
            method="GET",
            owasp=self.owasp,
            evidence={
                "path": rel,
                "status": status,
                "access": "login-form" if is_login else ("restricted" if restricted else "open"),
                "detail": f"The path /{rel} {detail}.",
            },
            remediation=(
                "Restrict administrative interfaces to trusted networks/VPN, require "
                "strong authentication and MFA, and remove management tooling from "
                "internet-facing hosts."
            ),
            # All three outcomes are observed facts about the response — a login form,
            # a real 200, or a 401/403 the site does not give to every path.
            verified=True,
        )
