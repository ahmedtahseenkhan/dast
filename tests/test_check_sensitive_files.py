"""Site check: sensitive-file exposure — signature-gated, low false positives."""

from __future__ import annotations

from urllib.parse import urlsplit

from detection.checks import SensitiveFilesCheck
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult


class _Server:
    """Serves a fixed map of path -> (status, body); everything else 404s."""

    def __init__(self, files: dict[str, str]) -> None:
        self._files = files

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        path = urlsplit(probe.url).path.lstrip("/")
        if path in self._files:
            tx = HttpTransaction("GET", probe.url, 200, {}, self._files[path], 1.0)
        else:
            tx = HttpTransaction("GET", probe.url, 404, {}, "Not Found", 1.0)
        return ProbeResult(probe, tx)


async def test_git_and_env_exposure_detected() -> None:
    server = _Server(
        {
            ".git/config": "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]",
            ".env": "APP_KEY=base64:abc\nDB_PASSWORD=s3cret\n",
        }
    )
    findings = await SensitiveFilesCheck().scan("https://app.example.com/", [], server)
    titles = {f.title for f in findings}
    assert "Git repository exposed" in titles
    assert "Environment file exposed" in titles
    assert all(f.severity == "high" for f in findings)


async def test_signature_gate_rejects_soft_404() -> None:
    """A catch-all page that returns 200 for everything must NOT be flagged."""
    catch_all = "<html><body>Welcome to our SPA</body></html>"
    server = _Server({p: catch_all for p in (".git/config", ".env", "backup.sql", "web.config")})
    assert await SensitiveFilesCheck().scan("https://app.example.com/", [], server) == []


async def test_sql_dump_detected() -> None:
    server = _Server({"backup.sql": "CREATE TABLE users (id INT);\nINSERT INTO users VALUES (1);"})
    findings = await SensitiveFilesCheck().scan("https://app.example.com/", [], server)
    assert findings and findings[0].title == "Database dump exposed"


async def test_private_key_exposed() -> None:
    server = _Server(
        {"server.key": "-----BEGIN RSA PRIVATE KEY-----\nMIIEabc\n-----END RSA PRIVATE KEY-----"}
    )
    findings = await SensitiveFilesCheck().scan("https://app.example.com/", [], server)
    assert findings and findings[0].title == "Private key exposed"
    assert findings[0].severity == "high"


async def test_gzip_backup_detected_by_magic() -> None:
    # gzip magic bytes 0x1f 0x8b — signature-gated so a soft-404 cannot match.
    server = _Server({"backup.tar.gz": "\x1f\x8b\x08\x00rest-of-archive"})
    findings = await SensitiveFilesCheck().scan("https://app.example.com/", [], server)
    assert findings and findings[0].title == "Backup archive exposed"


async def test_prometheus_metrics_exposure_detected() -> None:
    # OWASP Juice Shop serves its Prometheus metrics publicly (recall suite, 2026-11-28).
    server = _Server({"metrics": "# HELP http_requests_total Requests\n"
                                 "# TYPE http_requests_total counter\n"
                                 'http_requests_total{route="/rest/user/login"} 42\n'})
    findings = await SensitiveFilesCheck().scan("https://app.example.com/", [], server)
    assert [f.title for f in findings] == ["Prometheus metrics endpoint exposed"]
    assert findings[0].severity == "low"


async def test_a_page_called_metrics_is_not_prometheus() -> None:
    page = "<html><body><h1>Our metrics</h1><p># HELP desk</p></body></html>"
    server = _Server({"metrics": page})
    assert await SensitiveFilesCheck().scan("https://app.example.com/", [], server) == []


_REWRITE_ONLY = (
    '<?xml version="1.0" encoding="UTF-8"?>\n<configuration>\n  <system.webServer>\n'
    '    <rewrite><rules><clear /><rule name="r"><match url=".*" /></rule></rules></rewrite>\n'
    "  </system.webServer>\n</configuration>")
_WITH_SECRETS = (
    '<configuration><connectionStrings><add name="db" '
    'connectionString="Server=x;User Id=sa;Password=hunter2;" /></connectionStrings>'
    "</configuration>")


async def test_web_config_is_rated_by_what_it_holds() -> None:
    """The rating follows the content, not the filename: a web.config that serves only
    rewrite rules is a layout disclosure like .htaccess (Low); one holding a connection
    string or key is a credential leak (Medium). It was Medium whatever it held, so the
    same rewrite rules read Medium in one file and Low in the other (client report,
    2026-11-30)."""
    plain = await SensitiveFilesCheck().scan(
        "https://app.example.com/", [], _Server({"web.config": _REWRITE_ONLY}))
    leaky = await SensitiveFilesCheck().scan(
        "https://app.example.com/", [], _Server({"web.config": _WITH_SECRETS}))
    assert [f.severity for f in plain] == ["low"]
    assert [f.severity for f in leaky] == ["medium"]
    # The CVSS vector follows the rating, so score and band never disagree.
    assert plain[0].cvss != leaky[0].cvss
