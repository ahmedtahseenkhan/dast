"""Cloud storage buckets the target's own pages and scripts refer to.

Bucket names are one global namespace per provider. The bucket step guessed names
from the organisation's label (``acme``, ``acme-backup``, …) and reported a publicly
listable hit as HIGH against the target, though nothing tied that bucket to it: anyone
can create ``acme-backup`` (checks-config-passive-recon.md; audit RC8). A bucket the
application itself loads from or links to is the ownership link. Both crawlers pass
every page body (and the static crawler its same-origin scripts) through
:func:`bucket_refs`.
"""

from __future__ import annotations

import re

#: (provider, pattern whose ``b`` group is the bucket) for each way a bucket appears.
#: A path-style host must start the hostname, or ``b.s3.amazonaws.com/key`` would read
#: its object key as a second bucket.
_NAME = r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]"
_GCS_NAME = r"[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]"
_START = r"(?<![\w.-])"
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (provider, re.compile(pattern, re.I)) for provider, pattern in (
        ("s3", rf"\b(?P<b>{_NAME})\.s3[.-](?:[a-z0-9-]+\.)?amazonaws\.com"),
        ("s3", rf"{_START}s3[.-](?:[a-z0-9-]+\.)?amazonaws\.com/(?P<b>{_NAME})"),
        ("gcs", rf"{_START}storage\.(?:googleapis|cloud\.google)\.com/(?P<b>{_GCS_NAME})"),
        ("gcs", rf"\b(?P<b>{_GCS_NAME})\.storage\.googleapis\.com"),
        ("gcs", rf"\bfirebasestorage\.googleapis\.com/v0/b/(?P<b>{_GCS_NAME})"),
        ("azure", r"\b(?P<b>[a-z0-9]{3,24})\.blob\.core\.windows\.net"),
    )
)
#: A regional S3 host is not a bucket ("s3.eu-west-1.amazonaws.com").
_NOT_A_BUCKET = re.compile(r"^(?:s3|www)(?:[.-]|$)", re.I)


def bucket_refs(text: str | None) -> set[str]:
    """``provider:bucket`` for every bucket ``text`` refers to (lower case)."""
    out: set[str] = set()
    for provider, pattern in _PATTERNS:
        for m in pattern.finditer(text or ""):
            bucket = m.group("b").lower()
            if not _NOT_A_BUCKET.match(bucket):
                out.add(f"{provider}:{bucket}")
    return out
