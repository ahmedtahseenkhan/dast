"""Payload variants — coverage against input filters, not evasion.

A check sends one canonical payload. If the target's input layer pattern-matches that
exact string — an application WAF rule, a naive denylist, a keyword filter — and
rejects or strips it, the check sees no signal and reports *clean* while a real
vulnerability sits behind a lenient filter. That false negative is the failure mode a
scanner most needs to avoid.

This module supplies **equivalent spellings of the same payload** to try *only when
the first attempt looks filtered*, so the check reaches the vulnerability it would
otherwise miss. Three properties keep it honest and safe:

* **The oracle is unchanged.** A variant becomes a finding only if it produces the
  check's existing proof — a surfaced marker, a vendor SQL error, a confirmed
  break-out. A variant whose transform did not survive the app's decoding simply
  fails that proof and is discarded; it can never manufacture a false positive. This
  is what lets the transform set be generous without being reckless.
* **Filter-triggered.** Variants are sent only after :func:`looks_filtered` says the
  canonical payload drew a block the baseline did not. On an unfiltered target the
  check sends exactly what it sent before — no extra load.
* **Scoped and paced.** Every request goes through the check's own scope-guarded,
  rate-paced prober, so variants reach only the authorized target and never burst.

The transforms vary the payload *content* (case, SQL comment-spacing, HTML entities,
an extra layer of URL-encoding for double-decoding bugs). These are what reach the
application differently once the transport's own encoding is undone — a raw on-the-wire
re-encoding is the transport's job, not a payload's. ``flavor`` selects the set that
fits the injection class; the count is capped so a filtered input costs a bounded
handful of extra requests.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import quote

from scanner.inputs import InjectableInput
from scanner.transport import HttpTransaction, Prober, mutate

#: Status codes a filter/appliance returns to refuse a request, when the baseline did
#: not get one. A jump into this set is the clearest "you were blocked" signal.
_BLOCK_STATUSES = frozenset({403, 406, 419, 429, 494, 501})

#: Phrases well-known filtering appliances put in a block page. Matched only when the
#: baseline response did NOT contain them, so a site that always says "access denied"
#: for other reasons does not read as a block.
_BLOCK_MARKERS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bmod_security\b|\bmodsecurity\b",
        r"this (?:request|error) (?:has been|was) blocked",
        r"\brequest (?:rejected|blocked|denied|unsuccessful)\b",
        r"the requested url was rejected",          # F5 BIG-IP ASM
        r"\bweb application firewall\b|\bwaf\b",
        r"\bincapsula\b|\bimperva\b",
        r"attention required.{0,40}cloudflare",     # Cloudflare challenge/block
        r"\bakamai\b.{0,40}reference",               # Akamai reference error
        r"\bblocked by\b.{0,40}(?:security|firewall|policy)",
        r"malicious|threat detected|security policy violation",
    )
)


def looks_filtered(
    baseline: HttpTransaction | None, candidate: HttpTransaction
) -> str | None:
    """Why ``candidate`` looks like a filter block the ``baseline`` did not trigger,
    or ``None`` if it does not look blocked.

    Conservative on purpose: it reports a block only on evidence the baseline lacks —
    a status that jumped into :data:`_BLOCK_STATUSES`, or a known appliance block-page
    phrase newly present. A plain 404/500, or a page that merely differs, is not a
    block; those are the check's own concern.
    """
    base_status = baseline.status_code if baseline is not None else 200
    if candidate.status_code in _BLOCK_STATUSES and base_status not in _BLOCK_STATUSES:
        return f"HTTP {candidate.status_code} (was {base_status})"
    base_text = (baseline.text if baseline is not None else "") or ""
    cand_text = candidate.text or ""
    for rx in _BLOCK_MARKERS:
        if rx.search(cand_text) and not rx.search(base_text):
            return f"block-page marker: {rx.search(cand_text).group(0)!r}"  # type: ignore[union-attr]
    return None


# --------------------------------------------------------------- transforms
# Each takes the canonical payload and returns an equivalent spelling, or "" when the
# transform does not apply (no change, or nothing to transform) so it can be dropped.

_WORD = re.compile(r"[A-Za-z]{2,}")
_SPECIALS = "'\"<>()=;{}|&$`/ "


def _alternating_case(payload: str) -> str:
    """Toggle the case of letters. Meaning-preserving for case-insensitive grammars
    (SQL keywords, HTML tag/attribute names); for anything case-sensitive the oracle
    discards it. Defeats filters keyed to a keyword's exact case (``UNION``)."""
    out, upper = [], False
    for ch in payload:
        if ch.isalpha():
            out.append(ch.upper() if upper else ch.lower())
            upper = not upper
        else:
            out.append(ch)
    result = "".join(out)
    return result if result != payload else ""


def _sql_comment_spacing(payload: str) -> str:
    """Replace runs of spaces with an inline SQL comment. A SQL parser treats
    ``/**/`` as whitespace, so ``UNION SELECT`` and ``UNION/**/SELECT`` are the same
    statement — but a filter matching the literal ``UNION SELECT`` misses the second."""
    if " " not in payload:
        return ""
    return re.sub(r" +", "/**/", payload)


def _html_entities(payload: str, *, hex_form: bool) -> str:
    """Encode HTML metacharacters as numeric character references. Equivalent only
    where the app HTML-decodes the value before using it (a reflected value it
    un-escapes, or a stored-then-rendered one); elsewhere the oracle discards it."""
    specials = set("<>\"'&/")
    pieces = []
    changed = False
    for ch in payload:
        if ch in specials:
            pieces.append(f"&#x{ord(ch):x};" if hex_form else f"&#{ord(ch)};")
            changed = True
        else:
            pieces.append(ch)
    return "".join(pieces) if changed else ""


def _url_encoded_literal(payload: str) -> str:
    """Percent-encode the payload's metacharacters as *literal text* in the value.
    Reaches the app differently only when it URL-decodes its own input a second time
    (a double-decoding bug) — a real, specific class, so it is tried last."""
    encoded = quote(payload, safe="")
    return encoded if encoded != payload else ""


@dataclass(frozen=True)
class Variant:
    """One alternative spelling of a payload and the transform that produced it."""

    payload: str
    technique: str


#: Transform order per flavor: cheapest / most-likely first. ``generic`` is the
#: always-applicable subset for checks whose payloads are not SQL- or HTML-shaped.
_FLAVORS: dict[str, tuple[tuple[str, Callable[[str], str]], ...]] = {
    "sql": (
        ("mixed-case", _alternating_case),
        ("comment-spacing", _sql_comment_spacing),
        ("double-url-encoded", _url_encoded_literal),
    ),
    "xss": (
        ("mixed-case", _alternating_case),
        ("html-entity-decimal", lambda p: _html_entities(p, hex_form=False)),
        ("html-entity-hex", lambda p: _html_entities(p, hex_form=True)),
        ("double-url-encoded", _url_encoded_literal),
    ),
    "generic": (
        ("mixed-case", _alternating_case),
        ("double-url-encoded", _url_encoded_literal),
    ),
}

#: Ceiling on variants per filtered input, so a blocked probe costs a bounded number
#: of extra requests even if a flavor grows.
MAX_VARIANTS = 6


def variants_for(
    payload: str, flavor: str = "generic", *, limit: int = MAX_VARIANTS
) -> list[Variant]:
    """Equivalent spellings of ``payload`` for ``flavor``, ordered, de-duplicated, and
    never including the original. Pure and deterministic — the same payload always
    yields the same list, so a finding's variant replays faithfully (see verify.py)."""
    transforms = _FLAVORS.get(flavor, _FLAVORS["generic"])
    out: list[Variant] = []
    seen = {payload}
    for technique, fn in transforms:
        try:
            candidate = fn(payload)
        except Exception:  # a transform must never break the scan
            continue
        if candidate and candidate not in seen:
            seen.add(candidate)
            out.append(Variant(candidate, technique))
        if len(out) >= limit:
            break
    return out


#: An oracle decides whether a probe response proves the vulnerability. It is the
#: check's existing proof, handed in so the variant pass never invents its own.
Oracle = Callable[[HttpTransaction], bool]


@dataclass(frozen=True)
class Escalation:
    """The outcome of a filter-triggered variant pass."""

    transaction: HttpTransaction
    payload: str
    #: None when the canonical payload already proved it (no variant was needed);
    #: otherwise the transform that got through the filter.
    technique: str | None
    #: Why the canonical payload looked filtered (None when it was not filtered).
    filtered: str | None


async def escalate(
    inp: InjectableInput,
    prober: Prober,
    payload: str,
    oracle: Oracle,
    *,
    flavor: str = "generic",
    baseline: HttpTransaction | None = None,
    marker: str | None = None,
) -> Escalation | None:
    """Send ``payload``; if the oracle is satisfied, return it. If instead the response
    looks filtered, try equivalent variants in order and return the first the oracle
    accepts. Return ``None`` when nothing proves the vulnerability.

    This is the whole coverage mechanism: no variant is sent unless the canonical
    payload drew a visible block, and a variant counts only on the check's own proof.
    """
    result = await prober.send(mutate(inp, payload, marker=marker or payload))
    tx = result.transaction
    if not result.ok or tx is None:
        return None
    if oracle(tx):
        return Escalation(tx, payload, None, None)
    reason = looks_filtered(baseline, tx)
    if reason is None:
        return None  # not blocked — the input is simply not vulnerable here
    for variant in variants_for(payload, flavor):
        vr = await prober.send(mutate(inp, variant.payload, marker=marker or variant.payload))
        if vr.ok and vr.transaction is not None and oracle(vr.transaction):
            return Escalation(vr.transaction, variant.payload, variant.technique, reason)
    return None


__all__ = [
    "Escalation",
    "MAX_VARIANTS",
    "Oracle",
    "Variant",
    "escalate",
    "looks_filtered",
    "variants_for",
]
