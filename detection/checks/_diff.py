"""Shared boolean-differential helper for injection checks.

Several injection classes (SQL, NoSQL, XPath, LDAP) confirm blind injection the same
way: an *always-true* payload leaves the page ~unchanged while an *always-false* one
changes it, and the differential must **reproduce** (guarding against flaky/dynamic
pages). This factors that logic so each check only supplies its own payload pairs.
"""

from __future__ import annotations

import re

from scanner.inputs import InjectableInput
from scanner.transport import HttpTransaction, Prober, mutate

from ..responder import is_application
from ..similarity import similarity

_MAX = 20000
_SAME = 0.95
_DIFFERENT = 0.90


def echo_forms(injected: str) -> list[str]:
    """The ways a page writes back a value it was sent: verbatim, HTML-escaped, and
    percent-encoded as it sat in the request URL (upper- and lower-case hex, and with
    ``+`` for spaces). Longest first, so a longer form is removed before a shorter
    form inside it."""
    from html import escape
    from urllib.parse import quote, quote_plus

    encoded = quote(injected, safe="")
    forms = {
        injected,
        escape(injected, quote=True),
        escape(injected, quote=False),
        encoded,
        re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), encoded),
        quote_plus(injected, safe=""),
        escape(encoded, quote=True),
    }
    return sorted((f for f in forms if f), key=len, reverse=True)


def normalize(body: str, injected: str) -> str:
    """Strip the injected payload and collapse whitespace so reflection of the
    payload itself doesn't masquerade as a page difference.

    Every echoed form is stripped, not only the verbatim one: a page that writes its
    own URL back — a canonical link, ``og:url``, pagination, a Next.js RSC payload —
    carries the payload percent-encoded, so two payloads left two different URLs in
    otherwise identical pages and read as an LDAP filter differential (benchmark case
    ``precision-hpp-nextjs-url-echo``, 2026-11-28). Removing our own value in any
    encoding cannot hide the application's answer to it."""
    for form in echo_forms(injected):
        body = body.replace(form, "")
    return re.sub(r"\s+", " ", body[:_MAX]).strip()


def ratio(a: str, b: str) -> float:
    # Not difflib's default ratio: on bodies over ~200 chars its "junk" heuristic
    # collapses (a single changed nonce can drop it from ~0.99 to ~0.33), so the
    # 0.95/0.90 thresholds would not mean what they say on real pages. And not
    # SequenceMatcher(autojunk=False) either, which is right but takes seconds per
    # page and stopped the whole scan while it ran (detection/similarity.py).
    return similarity(a, b)


def answered_as_query(tx: HttpTransaction) -> bool:
    """Whether a response is the application answering a query that *ran*: a
    success, or a not-found (a false condition on a single-object lookup).

    A server error or a validation rejection is the input breaking something — a
    date cast, a type check — not a false condition being evaluated. Compared with a
    success, it differs completely, and that difference reads as a differential:
    a Next.js app answered ``from=2026-01-01*`` with data and
    ``from=2026-01-01)(!(dast=dast))`` with a 500 from Postgres's date cast, and four
    date parameters were reported as LDAP injection (High). The crash is the
    malformed-input check's finding, not an injection."""
    return tx.status_code < 400 or tx.status_code == 404


async def reproduces_baseline(
    inp: InjectableInput, prober: Prober, base_value: str, base_norm: str
) -> bool:
    """Whether the endpoint answers the SAME input near-identically on a repeat.

    A true/false (or wildcard/false) differential is only meaningful on a *stable*
    endpoint: where the body changes on every request — a per-response nonce, a field
    re-encrypted each call, a list that keeps growing — two *identical* requests
    diverge as much as any payload pair, so a divergence proves nothing about whether
    the input reached a query. A Laravel app's balance report re-encrypted a field and
    gained new invoices between calls, so two payloads that ran the same query still
    produced different pages and were read as LDAP injection. Resending the baseline
    value and requiring it to reproduce rules that out before a differential is trusted.
    """
    repeat = await prober.send(mutate(inp, base_value))
    if not repeat.ok or repeat.transaction is None or not is_application(repeat.transaction):
        return False
    return ratio(base_norm, normalize(repeat.transaction.text, base_value)) >= _SAME


async def confirm_boolean_pair(
    inp: InjectableInput,
    prober: Prober,
    base_norm: str,
    base_value: str,
    true_suffix: str,
    false_suffix: str,
) -> tuple[dict, HttpTransaction] | None:
    """Return (evidence, proving transaction) if the true/false differential holds AND
    reproduces, else None. The transaction is the false-condition response from the
    reproducing run — the observable half of the differential."""

    # A differential on a non-deterministic endpoint is noise (see reproduces_baseline):
    # confirm the baseline value reproduces before reading any true/false divergence.
    if not await reproduces_baseline(inp, prober, base_value, base_norm):
        return None

    async def once() -> tuple[dict, HttpTransaction] | None:
        t = await prober.send(mutate(inp, base_value + true_suffix))
        f = await prober.send(mutate(inp, base_value + false_suffix))
        if not t.ok or t.transaction is None or not f.ok or f.transaction is None:
            return None
        # The differential is only meaningful between two *application* responses. If a
        # WAF blocked the false payload, or a rate limiter refused either probe, the
        # "difference" is the intermediary, not the app answering the injected logic.
        if not is_application(t.transaction) or not is_application(f.transaction):
            return None
        # Both conditions must be answered as queries that ran (see answered_as_query).
        if not answered_as_query(t.transaction) or not answered_as_query(f.transaction):
            return None
        tn = normalize(t.transaction.text, base_value + true_suffix)
        fn = normalize(f.transaction.text, base_value + false_suffix)
        sim_true = ratio(base_norm, tn)
        sim_false = ratio(base_norm, fn)
        if sim_true >= _SAME and sim_false < _DIFFERENT:
            return {
                "true_payload": base_value + true_suffix,
                "false_payload": base_value + false_suffix,
                "similarity_base_vs_true": round(sim_true, 3),
                "similarity_base_vs_false": round(sim_false, 3),
            }, f.transaction
        return None

    first = await once()
    if first is None:
        return None
    again = await once()
    return (first[0], again[1]) if again is not None else None
