"""Site check: administrative-interface and interesting-path discovery (CWE-200).

The crawler only finds pages that are *linked*; admin consoles, management endpoints,
and leftover tooling usually are not. This probes a small, curated, bounded wordlist
of well-known administrative paths off the host root and reports the ones that are
reachable — flagging those that present a login form (a real admin interface) versus
a bare 200.

Deliberately bounded and high-precision: a fixed short list (not a fuzzing tier), and
a path counts only when it clearly exists — a 200 whose body is not the site's soft-404,
or an auth challenge (401/403). The per-host rate limit paces the probes.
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

        # Learn the soft-404 shape so a catch-all 200 site does not light up every path.
        soft404 = await self._soft_404_len(root, prober)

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
                status in (401, 403)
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
    async def _soft_404_len(root: str, prober: Prober) -> int | None:
        """Body length of a definitely-absent path, or None if that itself 404s cleanly."""
        probe = urljoin(root, "dast-nope-" + "x" * 12)
        res = await prober.send(ProbeRequest("GET", probe))
        if res.ok and res.transaction is not None and res.transaction.status_code == 200:
            return len(res.transaction.text or "")
        return None

    @staticmethod
    def _distinct_from_soft404(body: str, soft404_len: int | None) -> bool:
        if soft404_len is None:
            return True  # the site returns real 404s, so a 200 here is a real page
        # A page materially different in size from the soft-404 template is real.
        return abs(len(body or "") - soft404_len) / max(soft404_len, 1) > 0.2

    def _finding(self, url: str, rel: str, status: int, is_login: bool) -> Finding:
        detail = "presents a login form" if is_login else f"responds ({status})"
        title = (
            "Administrative login interface exposed"
            if is_login
            else "Administrative path reachable"
        )
        return Finding(
            check_id=self.check_id,
            title=title,
            severity=Severity.LOW if is_login else Severity.INFO,
            confidence=0.7 if is_login else 0.5,
            cwe=self.cwe,
            cvss=INFO_DISCLOSURE,
            target_url=url,
            location="path",
            method="GET",
            owasp=self.owasp,
            evidence={
                "path": rel,
                "status": status,
                "detail": f"The path /{rel} {detail}.",
            },
            remediation=(
                "Restrict administrative interfaces to trusted networks/VPN, require "
                "strong authentication and MFA, and remove management tooling from "
                "internet-facing hosts."
            ),
        )
