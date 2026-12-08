"""Active check: SQL injection (CWE-89) — error-based and boolean-based.

Both techniques verify before reporting, which is where the false-positive control
lives:

* **Error-based**: a stray single quote must produce a vendor SQL error that the
  baseline did not have, AND a *balanced* quote must make that error disappear
  (proving the error is quote-driven, not incidental), AND the quote error must
  reproduce. Three conditions → very low FP.
* **Boolean-based**: an always-true condition must leave the page ~unchanged while
  an always-false condition changes it — and the differential must *reproduce* on a
  second run (guards against dynamic/flaky pages). Both string and numeric contexts
  are attempted so we don't miss the parameter's actual context.
"""

from __future__ import annotations

import re
import uuid
from difflib import SequenceMatcher

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, expecting_delay, mutate

from ..attack import limited
from ..cvss import FULL_COMPROMISE
from ..engine import Finding, Severity
from ..payloads.sqli import (
    BALANCED_QUOTE,
    BOOLEAN_PAIRS,
    CONFIRM_DELAY_SECONDS,
    QUOTE,
    TIME_DELAY_SECONDS,
    has_sql_error,
    time_payloads,
    union_payloads,
    zero_delay,
)
from ..payloads.variants import looks_filtered, variants_for
from ..responder import all_application, is_application
from .base import ActiveCheck, finding_for_input

_MAX = 20000  # cap body length fed to the similarity comparison
_SIMILAR = 0.95
_DIFFERENT = 0.90

_REMEDIATION = (
    "Use parameterized queries / prepared statements (never string-concatenate user "
    "input into SQL). Apply least-privilege DB accounts and an allow-list for "
    "identifiers that cannot be parameterized."
)


def _norm(body: str, injected: str) -> str:
    """Strip the injected payload and collapse whitespace so reflection of the
    payload itself doesn't masquerade as a page difference."""
    b = body.replace(injected, "")[:_MAX]
    return re.sub(r"\s+", " ", b).strip()


def _ratio(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


#: The UNION control misspells ``SELECT`` as this. No SQL dialect accepts it after
#: ``UNION``, so a database can only answer the control with an error, never with rows.
_UNRUNNABLE_SELECT = "SELEKT"
_SELECT = re.compile("select", re.IGNORECASE)


def _union_markers() -> tuple[str, str]:
    return "dqa" + uuid.uuid4().hex[:6], "dqb" + uuid.uuid4().hex[:6]


def _unrunnable(payload: str, markers: tuple[str, str], fresh: tuple[str, str]) -> str | None:
    """``payload`` with fresh markers and ``SELECT`` misspelt: the same characters in
    the same places, except a few letters that make it SQL no database will run. A page
    that strips punctuation from an echo of the input treats it exactly as it treats
    the real payload; a database does not. ``None`` if there is no keyword to break."""
    control = payload
    for old, new in zip(markers, fresh, strict=True):
        control = re.sub(re.escape(old), new, control, flags=re.IGNORECASE)
    broken = _SELECT.sub(_UNRUNNABLE_SELECT, control)
    return broken if broken != control else None


class SqlInjectionCheck(ActiveCheck):
    check_id = "sql-injection"
    payload_limited = True  # tries only the policy's first N payloads (attack.limited)
    name = "SQL Injection"
    cwe = "CWE-89"
    owasp = "A03:2021 Injection"
    severity = Severity.CRITICAL
    cvss = FULL_COMPROMISE
    #: The time-based branch judges a payload's response time against the input's
    #: baseline (``_time_based``); probes from other checks in flight would stretch
    #: both, unevenly. Its probes go out with nothing else on the wire.
    serial = True

    def applies_to(self, inp: InjectableInput) -> bool:
        """SQL injection reaches the widest set of inputs: query/body, path segments
        and JSON fields (all parsed into the same query builders), cookies (session
        IDs and preferences routinely hit ``WHERE`` clauses), and request headers —
        User-Agent / X-Forwarded-For / Referer are commonly logged or looked up via
        SQL, and the error- and time-based oracles here work regardless of where the
        value entered."""
        return inp.location in {
            InputLocation.QUERY,
            InputLocation.BODY,
            InputLocation.PATH,
            InputLocation.JSON_POINTER,
            InputLocation.COOKIE,
            InputLocation.HEADER,
        }

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        base_value = inp.example_value or "1"
        base = await prober.send(mutate(inp, base_value))
        if not base.ok or base.transaction is None:
            return []
        # Every technique below compares against the baseline. If a rate limiter, CDN,
        # challenge or WAF answered it, there is nothing to compare against.
        if not is_application(base.transaction):
            return []
        base_text = base.transaction.text

        error_finding = await self._error_based(inp, prober, base_value, base_text)
        if error_finding is not None:
            return [error_finding]

        union_finding = await self._union_based(inp, prober, base.transaction)
        if union_finding is not None:
            return [union_finding]

        boolean_finding = await self._boolean_based(inp, prober, base_value, base_text)
        if boolean_finding is not None:
            return [boolean_finding]

        base_ms = base.transaction.elapsed_ms
        time_finding = await self._time_based(inp, prober, base_value, base_ms)
        return [time_finding] if time_finding is not None else []

    async def _error_based(self, inp, prober, base_value, base_text):  # type: ignore[no-untyped-def]
        if has_sql_error(base_text):
            return None  # target is already spewing SQL errors; too noisy to trust
        q = await prober.send(mutate(inp, base_value + QUOTE))
        if not q.ok or q.transaction is None or not is_application(q.transaction):
            return None
        signature = has_sql_error(q.transaction.text)
        if not signature:
            return None

        # Verify: balanced quote clears the error; the quote error reproduces.
        balanced = await prober.send(mutate(inp, base_value + BALANCED_QUOTE))
        requote = await prober.send(mutate(inp, base_value + QUOTE))
        if not balanced.ok or not requote.ok:
            return None
        # A throttle page has no SQL error in it either: "cleared" must be the
        # application answering the balanced quote, not the limiter refusing it.
        if not all_application(balanced.transaction, requote.transaction):
            return None
        cleared = has_sql_error(balanced.transaction.text) is None
        reproduced = has_sql_error(requote.transaction.text) is not None
        if not (cleared and reproduced):
            return None

        return finding_for_input(
            self,
            inp,
            title="SQL injection (error-based)",
            confidence=0.95,
            evidence={
                "technique": "error-based",
                "quote_payload": base_value + QUOTE,
                "error_signature": signature,
                "balanced_payload": base_value + BALANCED_QUOTE,
                "note": "Quote produced a SQL error; balanced quote cleared it; error reproduced.",
            },
            remediation=_REMEDIATION,
            # The reproduction probe is the proof: it carries both the injected quote
            # and the SQL error the server returned for it.
            transaction=requote.transaction,
        )

    async def _union_based(self, inp, prober, base_tx):  # type: ignore[no-untyped-def]
        """Inject UNION SELECT with a unique token; if the token surfaces in the
        response, and more often than a copy of the payload no database can run makes
        it surface (``_beyond_echo``), attacker-chosen data reached the output.
        Verified with a second, independent token.

        If every canonical payload is blocked by an input filter, a bounded pass of
        equivalent spellings (mixed case, comment-spaced keywords) is tried — the
        token-surfacing oracle is unchanged, so this only ever reaches a real
        injection behind a lenient filter, never invents one. ``base_tx`` is the
        unmodified-value response, the baseline the block is judged against."""
        hit = await self._union_probe(inp, prober, base_tx)
        if hit is None:
            return None
        payload1, token1, _, technique1, _ = hit
        verify = await self._union_probe(inp, prober, base_tx)
        if verify is None:
            return None
        control = verify[4]
        evidence = {
            "technique": "union-based",
            "payload": payload1,
            "surfaced_token": token1,
            "verification_payload": verify[0],
            # The token the saved (verification) response carries: what a replay of
            # that request must show (verify.py). The detection token is not in it.
            "verification_proof": verify[1],
            "control_payload": control["payload"],
            "note": (
                "UNION-selected token surfaced in the response, twice. The same payload "
                f"with SELECT misspelt, which no database can run, surfaced its token "
                f"{control['reflected']} time(s) against {control['shown']}, so the "
                "database put it there, not an echo of the input."
            ),
        }
        if technique1 is not None:
            # The canonical UNION was filtered; an equivalent spelling reached the DB.
            evidence["filter_bypassed"] = technique1
            evidence["note"] += (
                f" The canonical keyword form was blocked by an input filter; an "
                f"equivalent spelling ({technique1}) reached the database. This is a "
                "coverage note, not a second vulnerability — fix the SQL injection."
            )
        return finding_for_input(
            self,
            inp,
            title="SQL injection (UNION-based)",
            confidence=0.95,
            evidence=evidence,
            remediation=_REMEDIATION,
            # The verification probe's response contains the surfaced token — the
            # visible proof that attacker-chosen data reached the output.
            transaction=verify[2],
        )

    async def _union_probe(self, inp, prober, base_tx):  # type: ignore[no-untyped-def]
        markers = _union_markers()
        needle = "".join(markers)  # forms when the DB concatenates the markers
        payloads = limited(union_payloads(*markers))
        filtered = False
        for payload in payloads:
            r = await prober.send(mutate(inp, payload, marker=needle))
            if not r.ok or r.transaction is None:
                continue
            if needle in r.transaction.text:
                control = await self._beyond_echo(inp, prober, payload, markers, r.transaction)
                if control is not None:
                    return payload, needle, r.transaction, None, control
                continue  # an echo assembled it; other column counts may still run
            if not filtered and looks_filtered(base_tx, r.transaction):
                filtered = True
        if not filtered:
            return None  # not blocked — the input is simply not UNION-injectable
        # Filter-triggered coverage: equivalent spellings of one representative payload.
        for variant in variants_for(payloads[0], "sql"):
            vr = await prober.send(mutate(inp, variant.payload, marker=needle))
            if vr.ok and vr.transaction is not None and needle in vr.transaction.text:
                control = await self._beyond_echo(
                    inp, prober, variant.payload, markers, vr.transaction
                )
                if control is not None:
                    return variant.payload, needle, vr.transaction, variant.technique, control
        return None

    async def _beyond_echo(self, inp, prober, payload, markers, tx):  # type: ignore[no-untyped-def]
        """Did a database put the token in ``tx``, or did an echo of the input?

        The token is the two markers joined, and the payload always separates them
        with SQL (``'a'||'b'``, ``'a'+'b'``, ``CONCAT('a','b')``). A page that echoes
        the input after stripping quotes, pipes, plus signs or brackets — a redirect
        or "go back" link run through a URL sanitiser is the common one — joins the
        markers itself, with no database involved. So the same payload goes again
        with fresh markers and ``SELECT`` misspelt: an echo joins those markers just
        the same, a database cannot run the statement at all. The UNION counts only if
        the real payload shows its token more often than the control shows its own —
        which still holds for a real injection on a page that also echoes the input.

        Returns the control's numbers, or ``None`` when the token is no more than the
        echo explains, or when the control was not answered by the application."""
        fresh = _union_markers()
        control = _unrunnable(payload, markers, fresh)
        if control is None:
            return None
        cr = await prober.send(mutate(inp, control, marker="".join(fresh)))
        if not cr.ok or cr.transaction is None or not is_application(cr.transaction):
            return None
        shown = tx.text.count("".join(markers))
        reflected = cr.transaction.text.count("".join(fresh))
        if shown <= reflected:
            return None
        return {"payload": control, "shown": shown, "reflected": reflected}

    async def _time_based(self, inp, prober, base_value, base_ms):  # type: ignore[no-untyped-def]
        """A payload that sleeps only when injected must delay the response by ~the
        requested time; a zero-delay control must stay fast, and the delay must
        reproduce — ruling out a uniformly slow endpoint and network jitter."""
        delay = TIME_DELAY_SECONDS
        threshold = base_ms + delay * 1000 * 0.7
        fast_ceiling = base_ms + delay * 1000 * 0.5
        for index, payload in enumerate(limited(time_payloads(delay))):
            r = await prober.send(expecting_delay(mutate(inp, payload)))
            if not r.ok or r.transaction is None or r.transaction.elapsed_ms < threshold:
                continue
            if not is_application(r.transaction):
                continue  # a tarpitting limiter is slow too
            control = await prober.send(mutate(inp, zero_delay(payload, delay)))
            reinject = await prober.send(expecting_delay(mutate(inp, payload)))
            if not control.ok or not reinject.ok:
                continue
            # A limiter's fast 429 is not "the zero-delay control stayed fast".
            if not all_application(control.transaction, reinject.transaction):
                continue
            if (
                control.transaction.elapsed_ms < fast_ceiling
                and reinject.transaction.elapsed_ms >= threshold
            ):
                evidence = {
                    "technique": "time-based blind",
                    "payload": payload,
                    "delay_seconds": delay,
                    "baseline_ms": round(base_ms),
                    "delayed_ms": round(r.transaction.elapsed_ms),
                    "control_ms": round(control.transaction.elapsed_ms),
                    "note": "Injected delay moved response time; zero-delay control "
                    "stayed fast; delay reproduced.",
                }
                # Prove the delay is attacker-controlled by changing the requested
                # sleep: a demonstration of execution lifts the finding out of the
                # evidence gate (detection.provenance), which otherwise holds every
                # timing result at Medium pending a manual check.
                scaled = await self._confirm_scaling(
                    inp, prober, index, base_ms, r.transaction.elapsed_ms
                )
                if scaled is not None:
                    evidence["timing_confirmed"] = True
                    evidence["confirm_delay_seconds"] = CONFIRM_DELAY_SECONDS
                    evidence["confirm_delayed_ms"] = round(scaled)
                    evidence["note"] = (
                        f"Response time tracked the requested sleep: ~{CONFIRM_DELAY_SECONDS}s "
                        f"for SLEEP({CONFIRM_DELAY_SECONDS}) and ~{delay}s for SLEEP({delay}), "
                        "while the zero-delay control stayed fast. The delay is "
                        "attacker-controlled, which demonstrates the injected SQL ran."
                    )
                return finding_for_input(
                    self,
                    inp,
                    title="SQL injection (time-based blind)",
                    confidence=0.95 if scaled is not None else 0.9,
                    evidence=evidence,
                    remediation=_REMEDIATION,
                    # The reproduction probe: its elapsed_ms is the proof, so it is
                    # the transaction a reviewer should replay.
                    transaction=reinject.transaction,
                )
        return None

    async def _confirm_scaling(self, inp, prober, index, base_ms, delayed_ms):  # type: ignore[no-untyped-def]
        """Whether a second, shorter sleep produces a correspondingly shorter — but
        still clearly present — delay, returning its elapsed ms or None.

        One slow response can be a fixed slow path, a tarpit, or jitter. A delay that
        *tracks* the number we send cannot: the application evaluated our SLEEP(n).
        The confirmation sleep is the same payload at a different delay, so it exercises
        the identical injection point."""
        payload = time_payloads(CONFIRM_DELAY_SECONDS)[index]
        r = await prober.send(expecting_delay(mutate(inp, payload)))
        if not r.ok or r.transaction is None or not is_application(r.transaction):
            return None
        t = r.transaction.elapsed_ms
        gap = (TIME_DELAY_SECONDS - CONFIRM_DELAY_SECONDS) * 1000 * 0.5
        did_delay = t >= base_ms + CONFIRM_DELAY_SECONDS * 1000 * 0.6
        clearly_shorter = delayed_ms - t >= gap
        return t if did_delay and clearly_shorter else None

    async def _boolean_based(self, inp, prober, base_value, base_text):  # type: ignore[no-untyped-def]
        base_norm = _norm(base_text, base_value)
        for true_suffix, false_suffix in limited(BOOLEAN_PAIRS):
            diff, evidence, _ = await self._differential(
                inp, prober, base_norm, base_value, true_suffix, false_suffix
            )
            if not diff:
                continue
            # Verify: the differential must reproduce.
            again, _, proof = await self._differential(
                inp, prober, base_norm, base_value, true_suffix, false_suffix
            )
            if again:
                evidence["technique"] = "boolean-based"
                evidence["note"] = (
                    "True condition preserved the page; false changed it; reproduced."
                )
                return finding_for_input(
                    self,
                    inp,
                    title="SQL injection (boolean-based blind)",
                    confidence=0.8,
                    evidence=evidence,
                    remediation=_REMEDIATION,
                    # The false-condition response is what visibly differs from the
                    # baseline — the observable half of the differential.
                    transaction=proof,
                )
        return None

    async def _differential(  # type: ignore[no-untyped-def]
        self, inp, prober, base_norm, base_value, true_suffix, false_suffix
    ) -> tuple[bool, dict, object]:
        true_r = await prober.send(mutate(inp, base_value + true_suffix))
        false_r = await prober.send(mutate(inp, base_value + false_suffix))
        if not true_r.ok or not false_r.ok:
            return False, {}, None
        # A 429 for one half and the page for the other is the limiter, not a boolean.
        if not all_application(true_r.transaction, false_r.transaction):
            return False, {}, None
        true_norm = _norm(true_r.transaction.text, base_value + true_suffix)
        false_norm = _norm(false_r.transaction.text, base_value + false_suffix)
        sim_true = _ratio(base_norm, true_norm)
        sim_false = _ratio(base_norm, false_norm)
        is_diff = sim_true >= _SIMILAR and sim_false < _DIFFERENT
        evidence = {
            "true_payload": base_value + true_suffix,
            "false_payload": base_value + false_suffix,
            "similarity_base_vs_true": round(sim_true, 3),
            "similarity_base_vs_false": round(sim_false, 3),
        }
        return is_diff, evidence, false_r.transaction
