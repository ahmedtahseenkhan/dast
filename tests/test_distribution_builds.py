"""A version banner from a distribution build does not say whether a CVE is fixed.

``Server: Apache/2.4.52 (Ubuntu)`` was reported as a Critical known-vulnerable
component, with the advice to "upgrade Apache httpd from 2.4.52". Ubuntu ships its
security fixes in its own builds without changing that number, so the site's owner
was sent to the wrong fix: what matters is the installed package against Ubuntu's
security tracker. Upstream banners are unchanged.
"""

from __future__ import annotations

from detection.checks.info_disclosure import ServerBannerCheck
from detection.checks.known_components import KnownComponentsCheck
from scanner.transport import HttpTransaction


def _tx(server: str, powered: str = "") -> HttpTransaction:
    headers = {"server": server, **({"x-powered-by": powered} if powered else {})}
    return HttpTransaction("GET", "https://site.example/", 200, headers, "", 1.0)


def test_an_ubuntu_banner_asks_for_the_installed_package() -> None:
    (f,) = KnownComponentsCheck().inspect(_tx("Apache/2.4.52 (Ubuntu)"))
    assert f.title.startswith("Patch level unconfirmed: Apache httpd 2.4.52 (Ubuntu build) — ")
    assert f.title.endswith("upstream CVE(s) to check against installed package")
    # Not the report's Critical headline (analytics.shaheenom.com: all 48 CVEs were
    # fixed by Ubuntu backports); the advisories' severity stays in the evidence.
    assert str(f.severity) == "low"
    assert f.evidence["upstream_worst_severity"] in ("critical", "high")
    assert f.evidence["distribution"] == "Ubuntu"
    assert "apt list --installed apache2" in f.evidence["verification"]
    assert "Upgrade Apache httpd from" not in f.remediation
    assert "apt install --only-upgrade apache2" in f.remediation
    assert f.confidence < 0.8 and f.provenance == "inferred"
    (banner,) = ServerBannerCheck().inspect(_tx("Apache/2.4.52 (Ubuntu)"))
    assert "check the installed package" in banner.remediation
    assert "upgrade to a current supported release" not in banner.remediation


def test_rpm_distributions_get_their_own_command() -> None:
    (f,) = KnownComponentsCheck().inspect(_tx("Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips"))[:1]
    assert f.evidence["distribution"] == "CentOS"
    assert "rpm -q --changelog httpd | grep CVE-" in f.evidence["verification"]


def test_an_upstream_banner_keeps_the_upgrade_advice() -> None:
    (f,) = KnownComponentsCheck().inspect(_tx("Apache/2.4.49"))
    assert f.title == "Known-vulnerable component: Apache httpd 2.4.49"
    assert "distribution" not in f.evidence
    assert f.remediation.startswith("Upgrade Apache httpd from 2.4.49")
