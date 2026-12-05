"""Flow check: IDOR / Broken Object Level Authorization (CWE-639 / OWASP API1).

Authorization bugs can't be judged from one identity — you need two. This check runs
only when the scan is given **other authenticated identities** (personas, or the older
single second identity; detection/identities.py). For each input that looks like an
object reference, it asks:

  * **A** (primary session) requests the object with its own id → substantive 200.
  * **B** (each other identity) requests the *same* id → if B gets the same object, B
    is reading A's data across the authorization boundary.
  * **control**: B requests an implausible id → must come back *different*. This
    rules out public/un-scoped endpoints (where everyone sees the same thing for any
    id) — those are not IDOR and are suppressed.

Only when B sees A's specific object but *not* a random one do we report BOLA. One
finding per input names every identity that could read the object.

**Object pages the crawl found** (``/posts/{id}``: a path with exactly one identifier
segment) are asked about too. A rendered page carries each identity's own chrome (its
name, its role's menu, a banner), so whole pages are not compared. Instead the check
works out the object's own text: what A's page shows that neither A's page for an
absent id of the same shape nor A's view of a sibling page in the same layout (another
object of the kind, else the list above it) shows. The sibling is what removes the
chrome: an app's "not found" page is often drawn without its layout, and the menus and
banner then read as the object's text. B reads the object when its page shows that
text. A page an anonymous visitor also gets the text on is public, not BOLA.

An identity marked as sharing the main account's data (a teammate) is never asked:
reading those objects is its job.
"""

from __future__ import annotations

import html as _html
import re
from difflib import SequenceMatcher
from urllib.parse import urlsplit, urlunsplit

from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint, id_path
from scanner.transport import Prober, ProbeRequest, mutate

from ..cvss import BROKEN_ACCESS_CONTROL
from ..engine import Finding, Severity
from ..identities import LOWER, SECOND_IDENTITY, Identity, joined
from ..responder import all_application
from ..signed_in import refusal_in_page, shows_login_form
from .base import FlowCheck

_ID_NAMES = {
    "id", "uid", "user", "user_id", "userid", "account", "account_id", "acct",
    "doc", "docid", "document", "file", "fileid", "order", "order_id", "pid",
    "item", "itemid", "record", "rid", "profile", "key", "ref",
}
_SAME = 0.95
_DIFFERENT = 0.90
_MIN_BODY = 64  # ignore trivially-short responses (errors, redirects)
_MAX_INPUTS = 40
#: Object pages asked about per run, and per path template (/posts/{id}).
_MAX_OBJECT_PAGES = 20
_PER_TEMPLATE = 3
#: An object page must show at least this much text of its own to be compared, and
#: another identity must see this share of it to have read the object.
_MIN_OBJECT_TEXT = 40
_READ_SHARE = 0.8

_REMEDIATION = (
    "Enforce object-level authorization on every request: verify the authenticated "
    "user owns (or may access) the referenced object server-side, for every id, on "
    "every endpoint. Prefer unguessable identifiers as defense in depth, not as the "
    "control."
)


def _norm(body: str, value: str) -> str:
    return re.sub(r"\s+", " ", body.replace(value, "")).strip()[:20000]


def _ratio(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_CUID_RE = re.compile(r"^c[a-z0-9]{24}$")
_HEX24_RE = re.compile(r"^[0-9a-fA-F]{24}$")
_ULID_RE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$", re.IGNORECASE)
#: A valid v4 UUID that will not exist, for the control request. Fixed rather than
#: random so a finding's evidence is reproducible.
_ABSENT_UUID = "df1a0c3e-9b6d-4f21-8a77-0c5e2b4d9a11"


def _is_id_name(name: str) -> bool:
    """Whether a field name denotes an object reference.

    The fixed list below covers the bare names; this also accepts the ``*_id`` /
    ``*-id`` / ``*Id`` suffix, which is how almost every real identifier is spelled
    (``customer_id``, ``workspaceId``) and which a fixed list can never keep up with.
    Matched on the suffix boundary, so ``uuid``, ``valid`` and ``android`` — words
    that merely end in the letters — are not mistaken for references.
    """
    lowered = name.lower()
    if lowered in _ID_NAMES:
        return True
    if lowered.endswith(("_id", "-id")):
        return True
    # camelCase: a capital I directly before a final "d", with something before it.
    return len(name) > 2 and name.endswith("Id") and name[-3].islower()


def _leaf_name(name: str) -> str:
    """The field's own name, for a JSON pointer as well as a plain parameter:
    ``/order/customer_id`` is a reference to a customer, and reading only the whole
    pointer would miss every nested identifier in a body."""
    return name.rsplit("/", 1)[-1].lower()


def _looks_like_object_ref(inp: InjectableInput) -> bool:
    """Whether this input names an object we can ask a second identity for.

    **Path parameters are the canonical case** — ``GET /orders/{id}`` is the shape
    every OWASP API1 example takes — and they were previously excluded outright, so
    spec-derived APIs had their most likely BOLA surface untested. Only a path input
    that came from a definition is accepted: the importer templated it, so the
    segment is known to be a parameter rather than a guess about which part of a
    crawled URL happened to look like an identifier.
    """
    if inp.location == InputLocation.PATH:
        return bool(inp.operation)
    if inp.location not in {
        InputLocation.QUERY, InputLocation.BODY, InputLocation.JSON_POINTER
    }:
        return False
    value = inp.example_value or ""
    return value.isdigit() or _is_id_name(_leaf_name(inp.name))


def _alt_value(value: str) -> str:
    """An identifier of the *same shape* that should belong to nobody.

    Shape matters: the control request exists to prove the endpoint does not simply
    return the same thing for any id. Handing a validating API ``<uuid>-nonexistent``
    gets a 422 about the format, the control "differs" for a reason that has nothing
    to do with authorization, and the check reports a finding it has not established.
    """
    if value.isdigit():
        return str(int(value) + 90000001)
    if _UUID_RE.match(value):
        # In the vanishingly unlikely case the real id *is* our absent one, use a
        # different constant so the control is still a different object.
        if value.lower() == _ABSENT_UUID:
            return _ABSENT_UUID.replace("df1a", "ae2b")
        return _ABSENT_UUID
    # cuid, Mongo ObjectId, ULID: the same alphabet and length, a different tail.
    for shape, tail, other in ((_CUID_RE, "0dast404", "1dast404"),
                               (_HEX24_RE, "000000", "111111"),
                               (_ULID_RE, "000000", "111111")):
        if shape.match(value):
            return value[: -len(tail)] + (other if value.endswith(tail) else tail)
    return (value or "x") + "-dast404nonexistent"


class IdorCheck(FlowCheck):
    check_id = "idor-bola"
    name = "IDOR / Broken Object Level Authorization"
    cwe = "CWE-639"
    owasp = "A01:2021 Broken Access Control"
    severity = Severity.HIGH
    cvss = BROKEN_ACCESS_CONTROL

    def __init__(
        self, secondary: Prober | None = None, anonymous: Prober | None = None,
        identities: list[Identity] | None = None,
    ) -> None:
        # Every other identity that may not see the primary's data, each asked for its
        # objects. ``secondary`` is the older single one, the "second identity".
        self._others = [i for i in identities or [] if not i.shares_data]
        if secondary is not None and not identities:
            self._others = [Identity(SECOND_IDENTITY, LOWER, secondary)]
        # A caller with no credentials at all. An object an anonymous visitor reads
        # just as the owner does is public — a catalogue entry, an article, a shared
        # document — and two identities reading it alike is the design, not a missing
        # authorization (benchmark case ``precision-idor-public-catalogue``).
        self._anonymous = anonymous
        #: Object references this check asked the other identities for in its last run,
        #: or None before it ran: zero says the scan had none to test (coverage notes).
        self.objects_tested: int | None = None

    async def run(
        self, inputs: list[InjectableInput], endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        if not self._others:
            return []
        self.objects_tested = 0
        findings: list[Finding] = []
        seen: set[tuple[str, str, str, str]] = set()
        for inp in inputs:
            if not _looks_like_object_ref(inp) or inp.key in seen:
                continue
            seen.add(inp.key)
            if len(seen) > _MAX_INPUTS:
                break
            self.objects_tested += 1
            finding = await self._probe(inp, prober)
            if finding is not None:
                findings.append(finding)
        reported: set[str] = set()
        pages = _object_pages(endpoints)
        for url, template, index in pages:
            if template in reported:
                continue  # one finding per kind of object page
            self.objects_tested += 1
            sibling = _sibling(url, template, pages, endpoints)
            finding = await self._probe_page(url, template, index, prober, sibling)
            if finding is not None:
                reported.add(template)
                findings.append(finding)
        return findings

    async def _probe(self, inp: InjectableInput, primary: Prober) -> Finding | None:
        value = inp.example_value or "1"
        a = await primary.send(mutate(inp, value))
        if not a.ok or a.transaction is None or a.transaction.status_code != 200:
            return None
        a_body = a.transaction.text
        if len(a_body) < _MIN_BODY or refusal_in_page(a.transaction):
            # A 200 that refuses in words ("You don't have permission …") holds no
            # object for anyone else to read.
            return None
        a_norm = _norm(a_body, value)
        alt = _alt_value(value)

        readers: list[tuple[Identity, float, float]] = []
        for other in self._others:
            read = await self._reads(other.prober, inp, value, alt, a, a_norm)
            if read is not None:
                readers.append((other, *read))
        if not readers:
            return None

        anonymous_note = "not tested (no credential-free caller)"
        if self._anonymous is not None:
            anon = await self._anonymous.send(mutate(inp, value))
            if anon.ok and anon.transaction is not None and all_application(anon.transaction):
                tx = anon.transaction
                if (tx.status_code == 200 and refusal_in_page(tx) is None
                        and _ratio(a_norm, _norm(tx.text, value)) >= _SAME):
                    return None  # anyone may read this object: public, not IDOR
                anonymous_note = f"refused or different (HTTP {tx.status_code})"

        _, a_vs_b, b_vs_control = readers[0]
        labels = [r[0].label for r in readers]
        return Finding(
            check_id=self.check_id,
            title=f"IDOR / BOLA — {joined(labels)} read another user's object",
            severity=Severity.HIGH,
            confidence=0.75,
            cwe=self.cwe,
            target_url=inp.url,
            param=inp.name,
            location=str(inp.location),
            method=(inp.method or "GET").upper(),
            owasp=self.owasp,
            evidence={
                "object_id": value,
                "similarity_A_vs_B": a_vs_b,
                "similarity_B_vs_control": b_vs_control,
                "control_id": alt,
                "anonymous_caller": anonymous_note,
                "identities": [{"label": r[0].label, "level": r[0].level} for r in readers],
                "identities_tested": len(self._others),
                "note": f"Another identity ({joined(labels)}) retrieved the same object as "
                "the scan's own account, but a random id returned a different page — "
                "object-level authorization is missing.",
            },
            remediation=_REMEDIATION,
            verified=True,
        )

    async def _probe_page(self, url: str, template: str, index: int,
                          primary: Prober, sibling: str | None) -> Finding | None:
        """Whether another identity reads the object on a crawled page (/posts/{id})."""
        if sibling is None:
            return None  # nothing in the same layout to tell the object from the chrome
        a = await primary.send(ProbeRequest("GET", url))
        if not a.ok or a.transaction is None or a.transaction.status_code != 200:
            return None
        if len(a.transaction.text or "") < _MIN_BODY or refusal_in_page(a.transaction):
            return None
        split = urlsplit(url)
        segments = split.path.split("/")
        object_id = segments[index]
        segments[index] = _alt_value(object_id)
        control_url = urlunsplit((split.scheme, split.netloc, "/".join(segments), "", ""))
        ctrl = await primary.send(ProbeRequest("GET", control_url))
        if not ctrl.ok or ctrl.transaction is None:
            return None
        if not all_application(a.transaction, ctrl.transaction):
            return None
        near = await primary.send(ProbeRequest("GET", sibling))
        if not near.ok or near.transaction is None or near.transaction.status_code != 200:
            return None
        # The object's own text: on its page, and not on the page of an absent one nor on
        # a sibling page in the same layout (menus, banners, the signed-in name).
        object_lines = (_visible_lines(a.transaction.text)
                        - _visible_lines(ctrl.transaction.text)
                        - _visible_lines(near.transaction.text))
        if sum(len(line) for line in object_lines) < _MIN_OBJECT_TEXT:
            return None  # the page does not show this object apart from any other

        readers: list[tuple[Identity, float, object]] = []
        for other in self._others:
            b = await other.prober.send(ProbeRequest("GET", url))
            tx = b.transaction
            if not b.ok or tx is None or tx.status_code != 200 or not all_application(tx):
                continue
            if refusal_in_page(tx) or shows_login_form(tx):
                continue
            share = _share(object_lines, tx.text)
            if share >= _READ_SHARE:
                readers.append((other, round(share, 3), tx))
        if not readers:
            return None

        anonymous_note = "not tested (no credential-free caller)"
        if self._anonymous is not None:
            anon = await self._anonymous.send(ProbeRequest("GET", url))
            tx = anon.transaction
            if anon.ok and tx is not None and all_application(tx):
                if (tx.status_code == 200 and refusal_in_page(tx) is None
                        and _share(object_lines, tx.text) >= _READ_SHARE):
                    return None  # anyone may read this object: public, not IDOR
                anonymous_note = f"refused or different (HTTP {tx.status_code})"

        labels = [r[0].label for r in readers]
        sample = sorted(object_lines, key=len, reverse=True)[:2]
        return Finding(
            check_id=self.check_id,
            title=f"IDOR / BOLA — {joined(labels)} read another user's object",
            severity=Severity.HIGH,
            confidence=0.7,
            cwe=self.cwe,
            target_url=url,
            param="id",
            location=str(InputLocation.PATH),
            method="GET",
            owasp=self.owasp,
            evidence={
                "object_page": template,
                "object_id": object_id,
                "control_url": control_url,
                "layout_page": sibling,
                "object_text": [line[:120] for line in sample],
                "identities": [{"label": r[0].label, "level": r[0].level, "shown": r[1]}
                               for r in readers],
                "identities_tested": len(self._others),
                "anonymous_caller": anonymous_note,
                "note": f"The page of this object, found while crawling as the scan's own "
                f"account, shows its own text ({len(object_lines)} lines that neither the "
                "page of an absent id nor a sibling page in the same layout shows). Another "
                f"identity ({joined(labels)}) opened the "
                "same address and was shown that text. Confirm that it should not see this "
                "object; if it legitimately shares the main account's data, mark it so.",
            },
            remediation=_REMEDIATION,
            transaction=readers[0][2],
            verified=True,
        )

    @staticmethod
    async def _reads(other: Prober, inp: InjectableInput, value: str, alt: str,
                     a, a_norm: str) -> tuple[float, float] | None:  # type: ignore[no-untyped-def]
        """(A-vs-B, B-vs-control similarity) when ``other`` reads A's object and not a
        random one; None when it was refused or the endpoint is not object-scoped."""
        b = await other.send(mutate(inp, value))
        if not b.ok or b.transaction is None or b.transaction.status_code != 200:
            return None
        if refusal_in_page(b.transaction):
            # Alike because both were turned away in words, not because B got A's object.
            return None
        b_norm = _norm(b.transaction.text, value)
        if _ratio(a_norm, b_norm) < _SAME:
            return None  # B did not get A's object → properly authorized
        # Control: B on an implausible id must look different, else the endpoint is
        # not object-scoped (public) and this isn't IDOR.
        ctrl = await other.send(mutate(inp, alt))
        if not ctrl.ok or ctrl.transaction is None:
            return None
        # Three responses are compared; the application must have answered all three.
        # A 429 on the control "differs" from B's page and read as "the id is
        # object-scoped", and a challenge page served to both A and B read as "B got
        # A's object".
        if not all_application(a.transaction, b.transaction, ctrl.transaction):
            return None
        ctrl_norm = _norm(ctrl.transaction.text, alt)
        if _ratio(b_norm, ctrl_norm) >= _DIFFERENT:
            return None  # random id returns the same page → public, not IDOR
        return round(_ratio(a_norm, b_norm), 3), round(_ratio(b_norm, ctrl_norm), 3)


def _object_pages(endpoints: list[str]) -> list[tuple[str, str, int]]:
    """(url, template, identifier index) for the crawled pages that show one object,
    a few per template, in a fixed order so repeat scans ask about the same ones."""
    by_template: dict[str, list[tuple[str, int]]] = {}
    for url in sorted({canonical_endpoint(u) for u in endpoints}):
        found = id_path(url)
        if found is not None:
            by_template.setdefault(found[0], []).append((url, found[1]))
    out = [(url, template, index) for template, pages in by_template.items()
           for url, index in pages[:_PER_TEMPLATE]]
    return out[:_MAX_OBJECT_PAGES]


def _sibling(url: str, template: str, pages: list[tuple[str, str, int]],
              endpoints: list[str]) -> str | None:
    """A page in the same layout as ``url`` that is not its object: another object of
    the same kind, else the crawled page above it (/posts for /posts/{id})."""
    same = [u for u, t, _ in pages if t == template and u != url]
    if same:
        return same[0]
    parent = template.split("{id}", 1)[0].rstrip("/") or "/"
    crawled = {urlsplit(canonical_endpoint(u)).path: canonical_endpoint(u) for u in endpoints}
    return crawled.get(parent)


_INVISIBLE = re.compile(r"<(script|style|noscript|template)\b.*?</\1\s*>", re.I | re.S)
_TAG = re.compile(r"<[^>]+>")


def _visible_lines(text: str) -> set[str]:
    """The lines of text a person would read on the page."""
    body = _TAG.sub("\n", _INVISIBLE.sub(" ", text or ""))
    lines = (" ".join(_html.unescape(line).split()) for line in body.splitlines())
    return {line for line in lines if len(line) >= 3}


def _share(object_lines: set[str], page: str) -> float:
    """How much of the object's own text ``page`` shows, by length."""
    total = sum(len(line) for line in object_lines)
    seen = object_lines & _visible_lines(page)
    return sum(len(line) for line in seen) / total if total else 0.0
