"""Shared discovery contract: the injectable inputs the crawler finds.

These value objects are the hand-off between the **scanner core** (which discovers
where user-controllable data enters the app) and the **intelligence layer** (which
decides what to inject there). They live in the scanner because the scanner
*produces* them; detection *consumes* them. Keeping them here means the crawler has
zero dependency on any detection logic.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from urllib.parse import urlsplit, urlunsplit


class InputLocation(StrEnum):
    QUERY = "query"
    BODY = "body"
    HEADER = "header"
    COOKIE = "cookie"
    PATH = "path"
    JSON_POINTER = "json_pointer"
    FILE = "file"  # multipart file-upload field; probed by the file-upload check only


def canonical_endpoint(url: str) -> str:
    """scheme://host[:port]/path with query and fragment stripped.

    Used as the identity of an endpoint so that ``/search?q=1`` and ``/search?q=2``
    collapse to one endpoint when deduplicating injectable inputs.
    """
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


@dataclass(frozen=True)
class InjectableInput:
    """One user-controllable input point discovered on the target.

    Identity (for dedup) is (method, endpoint, location, name) — deliberately NOT
    the example value, so the same parameter seen with different values is one input.
    """

    url: str  # the endpoint URL (query stripped); full context kept in metadata
    method: str
    location: InputLocation
    name: str
    example_value: str = ""
    # Other fields of the same form (name -> default value), sent alongside the
    # injected field so the target actually processes the request. Many apps only
    # run a handler when its submit button / hidden fields are present.
    # Excluded from equality/hash (it's context, not identity).
    siblings: dict[str, str] = field(default_factory=dict, compare=False)

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (self.method.upper(), canonical_endpoint(self.url), str(self.location), self.name)
