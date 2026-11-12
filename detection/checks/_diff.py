"""Shared boolean-differential helper for injection checks.

Several injection classes (SQL, NoSQL, XPath, LDAP) confirm blind injection the same
way: an *always-true* payload leaves the page ~unchanged while an *always-false* one
changes it, and the differential must **reproduce** (guarding against flaky/dynamic
pages). This factors that logic so each check only supplies its own payload pairs.
"""

from __future__ import annotations

import re
from difflib import SequenceMatcher

from scanner.inputs import InjectableInput
from scanner.transport import HttpTransaction, Prober, mutate

from ..responder import is_application

_MAX = 20000
_SAME = 0.95
_DIFFERENT = 0.90


def normalize(body: str, injected: str) -> str:
    """Strip the injected payload and collapse whitespace so reflection of the
    payload itself doesn't masquerade as a page difference."""
    return re.sub(r"\s+", " ", body.replace(injected, "")[:_MAX]).strip()


def ratio(a: str, b: str) -> float:
    # autojunk=False: on bodies over ~200 chars the default "junk" heuristic collapses
    # the ratio (a single changed nonce can drop it from ~0.99 to ~0.33), so the
    # 0.95/0.90 thresholds would not mean what they say on real pages.
    return SequenceMatcher(None, a, b, autojunk=False).ratio()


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
