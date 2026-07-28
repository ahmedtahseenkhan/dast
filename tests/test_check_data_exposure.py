"""HTML-comment mining and secret/PII response-body sweep (passive)."""

from __future__ import annotations

from detection.checks import HtmlCommentDisclosureCheck, SensitiveDataExposureCheck
from scanner.transport import HttpTransaction


def _tx(body: str, ctype: str = "text/html") -> HttpTransaction:
    return HttpTransaction(
        "GET", "https://app.example.com/", 200, {"content-type": ctype}, body, 1.0
    )


# --------------------------------------------------------------- HTML comments
def test_suspicious_comment_flagged() -> None:
    body = "<html><!-- TODO: remove hardcoded admin password before deploy --></html>"
    findings = HtmlCommentDisclosureCheck().inspect(_tx(body))
    assert findings and findings[0].check_id == "html-comment-disclosure"


def test_benign_comment_ignored() -> None:
    body = "<html><!-- main content starts here --><!--[if IE]>x<![endif]--></html>"
    assert HtmlCommentDisclosureCheck().inspect(_tx(body)) == []


def test_comments_ignored_on_non_html() -> None:
    body = "// TODO password\n<!-- secret -->"
    assert HtmlCommentDisclosureCheck().inspect(_tx(body, ctype="application/javascript")) == []


# ------------------------------------------------------------- secrets and PII
def test_private_key_exposed_high() -> None:
    body = "config: -----BEGIN RSA PRIVATE KEY-----\nMIIExxx\n-----END RSA PRIVATE KEY-----"
    findings = SensitiveDataExposureCheck().inspect(_tx(body, ctype="text/plain"))
    assert findings and findings[0].severity == "high"
    assert findings[0].evidence["secret_type"] == "Private key"


def test_aws_key_detected() -> None:
    body = '{"aws_key":"AKIAIOSFODNN7EXAMPLE"}'
    findings = SensitiveDataExposureCheck().inspect(_tx(body, ctype="application/json"))
    assert any(f.evidence.get("secret_type") == "AWS access key id" for f in findings)


def test_jwt_detected_medium() -> None:
    jwt = (
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    )
    findings = SensitiveDataExposureCheck().inspect(_tx(f'{{"token":"{jwt}"}}'))
    jwts = [f for f in findings if f.evidence.get("secret_type") == "JSON Web Token"]
    assert jwts and jwts[0].severity == "medium"


def test_bulk_email_exposure() -> None:
    body = " ".join(f"user{i}@example.com" for i in range(12))
    findings = SensitiveDataExposureCheck().inspect(_tx(body))
    assert any(f.title == "Bulk email address exposure" for f in findings)


def test_few_emails_not_flagged() -> None:
    body = "Contact us at support@example.com or sales@example.com"
    findings = SensitiveDataExposureCheck().inspect(_tx(body))
    assert not any("email" in f.title.lower() for f in findings)


def test_luhn_valid_card_flagged_and_invalid_ignored() -> None:
    valid = SensitiveDataExposureCheck().inspect(_tx("pay 4111 1111 1111 1111 now"))
    assert any(f.title == "Possible card number exposure" for f in valid)
    invalid = SensitiveDataExposureCheck().inspect(_tx("order 1234 5678 9012 3456 ref"))
    assert not any(f.title == "Possible card number exposure" for f in invalid)


def test_clean_page_no_findings() -> None:
    assert SensitiveDataExposureCheck().inspect(_tx("<html><body>Hello</body></html>")) == []
