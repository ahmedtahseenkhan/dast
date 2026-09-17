"""Cloud storage bucket classifier (pure, no network)."""

from __future__ import annotations

from recon.cloud_storage import _candidate_names, classify_bucket


def test_candidate_names_from_domain_label() -> None:
    names = _candidate_names("www.acme.com")
    assert "acme" in names and "acme-backup" in names
    # derived from the apex label only, not the full host
    assert all(n.startswith("acme") for n in names)


def test_candidate_names_use_public_suffix_list() -> None:
    # Regression: ``easypaisa.com.pk`` used to yield ``com``, ``com-dev``, ``com-prod``
    # — buckets owned by whoever registered them, reported as the bank's at HIGH.
    names = _candidate_names("www.easypaisa.com.pk")
    assert names and all(n.startswith("easypaisa") for n in names)
    assert "com" not in names and "com-dev" not in names
    assert all(n.startswith("acme") for n in _candidate_names("acme.co.uk"))


def test_candidate_names_empty_for_ip_and_public_suffix() -> None:
    assert _candidate_names("203.0.113.9") == []
    assert _candidate_names("localhost") == []
    assert _candidate_names("com.pk") == []


def test_public_s3_listing_flagged() -> None:
    body = '<?xml version="1.0"?><ListBucketResult><Contents><Key>x</Key></Contents></ListBucketResult>'  # noqa: E501
    f = classify_bucket("s3", "acme", "https://acme.s3.amazonaws.com/", 200, body)
    assert f is not None and f.status == "public"


def test_azure_public_enumeration_flagged() -> None:
    f = classify_bucket("azure", "acme", "https://acme.blob.core.windows.net/acme", 200,
                        "<EnumerationResults><Blobs/></EnumerationResults>")
    assert f is not None and f.status == "public"


def test_access_denied_is_present_not_public() -> None:
    f = classify_bucket("s3", "acme", "https://acme.s3.amazonaws.com/", 403,
                        "<Error><Code>AccessDenied</Code></Error>")
    assert f is not None and f.status == "present"


def test_no_such_bucket_ignored() -> None:
    f = classify_bucket("s3", "acme", "https://acme.s3.amazonaws.com/", 404,
                        "<Error><Code>NoSuchBucket</Code></Error>")
    assert f is None
