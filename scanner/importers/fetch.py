"""Fetch an API definition from a URL at scan time.

Uploading a file pins the scan to the API as it was the day someone exported it. For
a scheduled or CI scan that is the wrong default: the spec moves with the code, and a
scan that tests last month's contract silently misses every endpoint added since —
reporting clean about routes it never knew existed.

Pointing at a URL closes that. The document is fetched at the start of each run and
parsed exactly as an uploaded one would be, so the scan always tests the API as it is
described *now*.

Two rules follow from this being a network fetch made on the operator's behalf:

* It goes through the **scope-guarded engine**. The spec is usually served by the
  target itself, but not always, and "the scanner will fetch any URL you name" is
  precisely the capability an authorization gate exists to withhold.
* The response is bounded and sniffed before it is trusted. A spec URL that has
  quietly become an HTML login page, or a 200-response that is really an SPA's
  catch-all, must fail loudly rather than parse to zero endpoints and read as an API
  with nothing to test.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from scanner.http_engine.engine import GuardedHttpEngine
from scanner.scope import ScopeError

from .definition import MAX_DEFINITION_BYTES, DefinitionError

#: The unmistakable shape of an HTML page. A spec URL that starts returning one is a
#: login redirect or an SPA catch-all, not a definition.
_HTML_MARKERS = ("<!doctype html", "<html")


@dataclass(frozen=True)
class FetchedDefinition:
    """A definition retrieved from a URL, with what is needed to spot it changing."""

    content: str
    url: str
    content_type: str = ""
    etag: str | None = None
    last_modified: str | None = None

    @property
    def digest(self) -> str:
        """A stable hash of the document, for telling "the API changed" from "the
        scan ran again". Compared across runs, never used for security."""
        return hashlib.sha256(self.content.encode("utf-8", errors="replace")).hexdigest()


async def fetch_definition(url: str, engine: GuardedHttpEngine) -> FetchedDefinition:
    """GET ``url`` through the scope gate and return it as a definition document.

    Raises :class:`DefinitionError` with an operator-readable message for every
    failure — refused by scope, unreachable, an error status, too large, or something
    that is plainly not a definition.
    """
    try:
        resp = await engine.get(url, headers={"Accept": "application/json, application/yaml, */*"})
    except ScopeError as exc:
        raise DefinitionError(
            f"the API definition URL {url} was refused by the scope gate ({exc.reason}). "
            "Add its host to the scan's scope and authorize it — fetching a document is "
            "a real request and is gated like any other."
        ) from exc
    except Exception as exc:  # noqa: BLE001 — a transport failure is the user's problem
        raise DefinitionError(
            f"could not fetch the API definition from {url}: {type(exc).__name__}: {exc}"
        ) from exc

    if resp.status_code >= 400:
        raise DefinitionError(
            f"the API definition URL {url} returned {resp.status_code}. "
            "Check the URL, and whether it needs credentials the scan was not given."
        )

    content = resp.text
    if len(content.encode("utf-8", errors="ignore")) > MAX_DEFINITION_BYTES:
        raise DefinitionError(
            f"the API definition at {url} is larger than "
            f"{MAX_DEFINITION_BYTES // (1024 * 1024)} MB"
        )
    if not content.strip():
        raise DefinitionError(f"the API definition URL {url} returned an empty document")

    content_type = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
    head = content.lstrip()[:200].lower()
    if any(marker in head for marker in _HTML_MARKERS):
        raise DefinitionError(
            f"the API definition URL {url} returned an HTML page, not a definition — "
            "it is probably redirecting to a login, or the URL is wrong. Scanning would "
            "have found no endpoints and reported nothing to test."
        )
    # A wrong content-type is deliberately not fatal: plenty of servers label a spec
    # text/html or octet-stream. The format detector gets the final say, and its error
    # names the real problem. Only an actual HTML *document* (above) is refused here.
    return FetchedDefinition(
        content=content,
        url=url,
        content_type=content_type,
        etag=resp.headers.get("etag"),
        last_modified=resp.headers.get("last-modified"),
    )
