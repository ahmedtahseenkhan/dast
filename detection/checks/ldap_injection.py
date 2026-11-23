"""Active check: LDAP injection (CWE-90) — error-based and filter-differential.

Error-based: LDAP filter metacharacters surface a directory/JNDI error the baseline
lacked. Differential: a broadening payload (``*``) and a narrowing/false clause must
produce *different* result pages (and reproduce) — meaning our input reaches the LDAP
filter. If both look the same, the input was escaped and nothing is reported.
"""

from __future__ import annotations

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..cvss import INJECTION_DATA_ACCESS
from ..engine import Finding, Severity
from ..payloads.injection_misc import (
    LDAP_ERROR_SIGNATURES,
    LDAP_ERROR_TRIGGER,
    LDAP_FALSE,
    LDAP_WILDCARD,
)
from ..responder import is_application
from ._diff import answered_as_query, normalize, ratio, reproduces_baseline
from .base import ActiveCheck, finding_for_input

_DIFFERENT = 0.90
_REMEDIATION = (
    "Escape LDAP filter metacharacters ( * ( ) \\ NUL ) per RFC 4515 before building "
    "search filters, or use a parameterized directory API. Bind with least privilege."
)


def _has_error(text: str) -> str | None:
    for sig in LDAP_ERROR_SIGNATURES:
        m = sig.search(text)
        if m:
            return m.group(0)
    return None


class LdapInjectionCheck(ActiveCheck):
    check_id = "ldap-injection"
    name = "LDAP Injection"
    cwe = "CWE-90"
    owasp = "A03:2021 Injection"
    severity = Severity.HIGH
    cvss = INJECTION_DATA_ACCESS

    def applies_to(self, inp: InjectableInput) -> bool:
        """LDAP injection accepts query/body plus path segments and JSON fields —
        all reach the LDAP filter the app assembles. Cookies/headers are excluded:
        they rarely become directory-filter operands, so testing them there is noise."""
        return inp.location in {
            InputLocation.QUERY,
            InputLocation.BODY,
            InputLocation.PATH,
            InputLocation.JSON_POINTER,
        }

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        base_value = inp.example_value or "a"
        base = await prober.send(mutate(inp, base_value))
        if not base.ok or base.transaction is None:
            return []

        if _has_error(base.transaction.text) is None:
            trig = await prober.send(mutate(inp, base_value + LDAP_ERROR_TRIGGER))
            if trig.ok and trig.transaction is not None:
                sig = _has_error(trig.transaction.text)
                if sig:
                    return [self._finding(inp, "error-based", {
                        "error_signature": sig, "payload": base_value + LDAP_ERROR_TRIGGER}, 0.8,
                        # This response is where the directory/JNDI error surfaced,
                        # against a baseline that had none.
                        transaction=trig.transaction)]

        confirmed = await self._filter_differential(
            inp, prober, base_value, base.transaction.status_code,
            normalize(base.transaction.text, base_value),
        )
        if confirmed:
            evidence, proof = confirmed
            # The wildcard response from the reproducing pair: it carries the
            # broadened result set that diverged from the false clause.
            return [self._finding(inp, "filter-differential", evidence, 0.7, transaction=proof)]
        return []

    async def _filter_differential(self, inp, prober, base_value, base_status, base_norm):  # type: ignore[no-untyped-def]
        """Returns (evidence, wildcard transaction) when the differential holds AND
        reproduces, else ``None``.

        The wildcard broadens a filter the baseline value already ran, so it must be
        answered the way the baseline was, with a success. Two rejections differ only
        where each error message echoes its own input: app.nexusline.io answered both
        values of an id parameter with FastAPI's 422 ("found * at 36", "found ) at
        36"), the payloads never reached a query, and 20 ids were reported as LDAP
        injection.

        The endpoint must also be stable: shaheenom.com's balance report re-encrypted
        a field and gained invoices between calls, so wildcard and false diverged
        though both ran the identical query. Require the baseline to reproduce first."""
        if not await reproduces_baseline(inp, prober, base_value, base_norm):
            return None

        async def pair():  # type: ignore[no-untyped-def]
            w = await prober.send(mutate(inp, base_value + LDAP_WILDCARD))
            f = await prober.send(mutate(inp, base_value + LDAP_FALSE))
            if not w.ok or w.transaction is None or not f.ok or f.transaction is None:
                return None
            # A WAF that blocks the LDAP metacharacters, or a rate limiter that refuses
            # one of the pair, makes the two responses differ for a reason that has
            # nothing to do with an LDAP filter. Only compare application responses.
            if not is_application(w.transaction) or not is_application(f.transaction):
                return None
            if w.transaction.status_code >= 400 or w.transaction.status_code != base_status:
                return None
            # The false clause must narrow a query that ran, not crash it: a 500 from a
            # date cast is not an empty filter (analytics.shaheenom.com, see
            # answered_as_query).
            if not answered_as_query(f.transaction):
                return None
            wn = normalize(w.transaction.text, base_value + LDAP_WILDCARD)
            fn = normalize(f.transaction.text, base_value + LDAP_FALSE)
            sim = ratio(wn, fn)
            if sim < _DIFFERENT and wn:  # broaden vs false diverge → input hit the filter
                return {"wildcard_payload": base_value + LDAP_WILDCARD,
                        "false_payload": base_value + LDAP_FALSE,
                        "similarity_wildcard_vs_false": round(sim, 3),
                        "statuses": f"baseline {base_status}, wildcard "
                                    f"{w.transaction.status_code}, false "
                                    f"{f.transaction.status_code}"}, w.transaction
            return None

        first = await pair()
        if first is None:
            return None
        again = await pair()
        return (first[0], again[1]) if again is not None else None

    def _finding(self, inp, technique, evidence, confidence, *, transaction=None):  # type: ignore[no-untyped-def]
        return finding_for_input(
            self, inp,
            title=f"LDAP injection ({technique})",
            confidence=confidence,
            evidence={"technique": technique, **evidence},
            remediation=_REMEDIATION,
            transaction=transaction,
        )
