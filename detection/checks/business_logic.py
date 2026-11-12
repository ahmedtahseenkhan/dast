"""Active checks: business-logic slices a scanner can test mechanically. DESTRUCTIVE.

General business-logic testing needs a human who knows the app's rules, but two
common, mechanical slices are automatable:

* **Numeric tampering** (CWE-840) — money/quantity fields that accept values they
  never should: a **negative** price/quantity (refund/credit abuse) or a **zero** price
  (free checkout). This targets inputs whose name looks like a price/quantity/amount
  and checks whether a negative or zero value is *accepted* where a valid control
  value and an obviously-invalid one are handled differently.
* **Single-use code reuse** (CWE-837) — a coupon, voucher, gift card or reward code
  redeemed a second time. See :class:`BusinessLogicReuseCheck`.

Low-confidence by nature (acceptance here is a strong hint, not proof of a booking),
so both are reported for manual confirmation and gated DESTRUCTIVE — submitting
tampered amounts can create real orders/transactions, and redeeming a code uses it up.
Field-name-scoped to stay low-FP.
"""

from __future__ import annotations

import json
import re
import secrets
from collections import Counter
from urllib.parse import urlsplit

from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint
from scanner.transport import HttpTransaction, Prober, mutate

from ..cvss import BROKEN_ACCESS_CONTROL, SINGLE_USE_BYPASS
from ..engine import Finding, RiskClass, Severity
from ..responder import all_application, is_application
from ._diff import normalize, ratio
from .base import ActiveCheck, finding_for_input

_MONEY_QTY = re.compile(
    r"price|amount|qty|quantity|count|total|cost|balance|credit|discount|fee|"
    r"sum|value|points|units|stock",
    re.IGNORECASE,
)
# Error/validation markers that mean the tampered value was rejected (good).
_REJECTED = re.compile(
    r"invalid|not allowed|must be|cannot be|negative|too (?:low|small|large)|"
    r"out of range|error|rejected|minimum|forbidden",
    re.IGNORECASE,
)

_REMEDIATION = (
    "Validate money and quantity fields server-side against business rules (reject "
    "negative and zero where invalid, enforce min/max), and re-derive prices/totals "
    "server-side from trusted data — never from client-supplied amounts."
)


class BusinessLogicNumericCheck(ActiveCheck):
    check_id = "business-logic-numeric-tampering"
    name = "Business logic — numeric field tampering"
    cwe = "CWE-840"
    owasp = "A04:2021 Insecure Design"
    severity = Severity.MEDIUM
    cvss = BROKEN_ACCESS_CONTROL

    def applies_to(self, inp: InjectableInput) -> bool:
        if inp.location not in {InputLocation.QUERY, InputLocation.BODY}:
            return False
        return bool(_MONEY_QTY.search(inp.name)) and (inp.example_value or "1").strip().lstrip(
            "-"
        ).replace(".", "", 1).isdigit()

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        # Control: an obviously-invalid non-numeric value should be rejected — if the
        # endpoint accepts anything, it isn't validating and we can't attribute meaning.
        control = await prober.send(mutate(inp, "notanumber"))
        if not control.ok or control.transaction is None:
            return []
        if not is_application(control.transaction):
            # A 429 or WAF block on the junk control is not "the endpoint validates".
            return []
        control_rejected = self._rejected(control.transaction)

        for tampered, label in (("-1", "negative"), ("0", "zero")):
            res = await prober.send(mutate(inp, tampered))
            if not res.ok or res.transaction is None:
                continue
            tx = res.transaction
            if not is_application(tx):
                continue  # refused by something in front of the app: no verdict
            if tx.status_code >= 400 or self._rejected(tx):
                continue  # the tampered value was rejected → good
            # Accepted, and the endpoint DOES validate (it rejected the junk control):
            # accepting a negative/zero money-or-qty value is a real logic smell.
            if control_rejected:
                return [
                    finding_for_input(
                        self,
                        inp,
                        title=f"Business logic — {label} value accepted for '{inp.name}'",
                        confidence=0.45,
                        severity=Severity.MEDIUM,
                        evidence={
                            "field": inp.name,
                            "accepted_value": tampered,
                            "note": f"The endpoint validates input (it rejected a non-numeric "
                            f"control) yet accepted {tampered} for a money/quantity field. "
                            "Confirm manually whether this enables refund/credit abuse or a "
                            "free/underpriced transaction.",
                            "verification": "Complete the flow with the tampered value and "
                            "confirm the order/credit is actually recorded at that amount.",
                        },
                        remediation=_REMEDIATION,
                        transaction=tx,
                        # Acceptance of the value is observed; abuse is inferred.
                        verified=False,
                    )
                ]
        return []

    @staticmethod
    def _rejected(tx: HttpTransaction) -> bool:
        return tx.status_code >= 400 or bool(_REJECTED.search(tx.text or ""))


# ------------------------------------------------------------ single-use reuse
#: Field names that carry a code the application should honour once.
_CODE_FIELD = re.compile(
    r"coupon|promo|voucher|gift[-_]?card|giftcard|redeem|redemption|rebate|"
    r"(?:reward|claim|referral|discount|offer)[-_]?code",
    re.IGNORECASE,
)
#: A field named just ``code`` counts only on an endpoint whose path says what it is.
_CODE_PATH = re.compile(
    r"coupon|promo|voucher|gift|redeem|redemption|reward|referral|discount|offer",
    re.IGNORECASE,
)
#: Fields that match the words above but hold an amount or a different kind of code.
_NOT_A_CODE = re.compile(
    r"amount|price|qty|quantity|total|balance|percent|value|count|date|expir|"
    r"otp|captcha|verif|2fa|mfa|totp|sms|zip|post(?:al)?[-_]?code|country|currency",
    re.IGNORECASE,
)
#: Values the crawler and importers fill in when they have no real one: a code that
#: was never redeemed by anyone tells us nothing, so these are not sent.
_PLACEHOLDERS = frozenset({"", "test", "string", "scanner", "example", "1", "0"})
#: Redemption is a write; a GET with a ``promo`` filter is a listing, not a claim.
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: Phrases an application uses to refuse a code. Counted, not just matched, so a
#: template that always carries one (Bootstrap's ``invalid-feedback``) cancels out
#: when two responses are compared.
_REFUSED = re.compile(
    r"invalid|expired|already\s+(?:been\s+)?(?:used|applied|redeemed|claimed)|"
    r"no\s+longer\s+(?:valid|available|active)|"
    r"not\s+(?:valid|found|applicable|eligible|available|recogni[sz]ed)|"
    r"does\s*n[o']t\s+exist|limit\s+(?:reached|exceeded)|usage\s+limit|"
    r"(?:cannot|can't|can\s+not)\s+be\s+(?:used|applied|redeemed|combined)|"
    r"unable\s+to\s+(?:apply|redeem)|\berror\b|failed|"
    r'"(?:success|ok|valid|applied)"\s*:\s*false',
    re.IGNORECASE,
)

#: Figures a redemption changes: a cart total, an account balance, loyalty points.
_AMOUNT_KEY = re.compile(
    r"total|balance|credit|discount|points|subtotal|saving|wallet|reward", re.IGNORECASE
)
_AMOUNT_TEXT = re.compile(
    r"\b(?P<k>(?:sub)?total|balance|credit|discount|points|savings?|wallet)\b"
    r"[^0-9<>\-]{0,24}?(?P<v>-?\d[\d,]*(?:\.\d+)?)",
    re.IGNORECASE,
)
_NUMBER = re.compile(r"-?\d[\d,]*(?:\.\d+)?")
_TEXT_LIMIT = 20000

_REUSE_REMEDIATION = (
    "Enforce single use on the server, in the same transaction that grants the benefit: "
    "record each redemption under a uniqueness constraint (code, or code and account), "
    "or consume the code with a conditional update (UPDATE … SET used = true WHERE "
    "code = ? AND used = false) and grant the benefit only when it changed a row. That "
    "also holds when two requests arrive at once. Re-applying a code to the same cart "
    "should be idempotent: it must never stack the discount."
)


def _field_name(inp: InjectableInput) -> str:
    """The field's own name — the last JSON-pointer segment for a pointer
    (``/order/coupon`` → ``coupon``)."""
    if inp.name.startswith("/"):
        segments = [s for s in inp.name.split("/") if s and not s.isdigit()]
        return segments[-1] if segments else inp.name
    return inp.name


def _refusals(text: str, value: str) -> Counter[str]:
    """How often each refusal phrase appears, with the submitted value cut out so a
    code that happens to spell one ("FAILED10") cannot count."""
    body = normalize(text or "", value) if value else (text or "")[:_TEXT_LIMIT]
    return Counter(m.group(0).lower() for m in _REFUSED.finditer(body))


def _amounts(tx: HttpTransaction) -> dict[str, str]:
    """Money-like figures in a response, by where they sit: a JSON key path, or the
    label and its occurrence number in text ("total#0")."""
    text = (tx.text or "")[:_TEXT_LIMIT]
    out: dict[str, str] = {}
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, (dict, list)):
        def walk(node: object, path: str) -> None:
            items = node.items() if isinstance(node, dict) else enumerate(node)  # type: ignore[union-attr]
            for key, value in items:
                where = f"{path}.{key}" if path else str(key)
                if isinstance(value, (dict, list)):
                    walk(value, where)
                elif not _AMOUNT_KEY.search(str(key)) or isinstance(value, bool):
                    continue
                elif isinstance(value, (int, float)) or (
                    isinstance(value, str) and _NUMBER.fullmatch(value.strip())
                ):
                    out[where] = str(value).strip()
        walk(data, "")
        return out
    seen: Counter[str] = Counter()
    for m in _AMOUNT_TEXT.finditer(text):
        label = m.group("k").lower()
        out[f"{label}#{seen[label]}"] = m.group("v")
        seen[label] += 1
    return out


def _mask(code: str) -> str:
    """Enough of the code to recognise it in the request, not enough to redeem it."""
    return code[:2] + "*" * max(len(code) - 2, 2)


class BusinessLogicReuseCheck(ActiveCheck):
    """A single-use code (coupon, voucher, gift card, reward) accepted a second time
    (CWE-837 — improper enforcement of a single, unique action). DESTRUCTIVE.

    The scanner cannot invent a valid code, so this works only with one the scan
    already holds: the value a recorded request carried (a HAR or Postman import, or a
    request captured while crawling). A tester who applies a test coupon once while
    recording gives the scan everything it needs. Fields holding a placeholder the
    scanner filled in itself are skipped.

    Three requests, one after another, under the scan's normal pacing:

    1. the recorded code — it must be accepted, or there is nothing to test (it is
       invalid, or was already used before the scan);
    2. a made-up code that cannot exist — it must be refused *visibly* (an error
       status, or a refusal phrase the first response lacks), or the endpoint answers
       valid and invalid codes alike and acceptance cannot be read from it;
    3. the recorded code again. Accepted like the first — no error status, no new
       refusal phrase, and closer to the first response than to the refusal — is the
       finding.

    When a total, balance or points figure in the response moves again on the second
    use, the benefit was very likely granted twice and the finding says so with a
    higher confidence. Either way it stays unverified: re-applying a code to the same
    cart is often harmlessly idempotent, and only the order or account shows whether
    the discount was really granted twice. Concurrent redemption (two requests at
    once) is not tested; that stays a manual test. Each endpoint and field is tested
    once per scan, since each run uses the code up.
    """

    check_id = "business-logic-single-use-reuse"
    name = "Business logic — single-use code accepted twice"
    cwe = "CWE-837"
    owasp = "A04:2021 Insecure Design"
    severity = Severity.MEDIUM
    risk_class = RiskClass.DESTRUCTIVE  # redeems a real code → opt-in only
    cvss = SINGLE_USE_BYPASS

    def __init__(self) -> None:
        # Each run spends the code: never test the same field twice in a scan.
        self._tested: set[tuple[str, str, str]] = set()

    def applies_to(self, inp: InjectableInput) -> bool:
        if inp.location not in {InputLocation.QUERY, InputLocation.BODY,
                                InputLocation.JSON_POINTER}:
            return False
        if inp.method.upper() in _SAFE_METHODS:
            return False
        if inp.example_value.strip().lower() in _PLACEHOLDERS:
            return False
        name = _field_name(inp)
        if _NOT_A_CODE.search(name):
            return False
        return bool(_CODE_FIELD.search(name)) or (
            name.lower() == "code" and bool(_CODE_PATH.search(urlsplit(inp.url).path))
        )

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        key = (inp.method.upper(), canonical_endpoint(inp.url), inp.name)
        if key in self._tested:
            return []
        self._tested.add(key)
        code = inp.example_value

        first = await self._send(inp, prober, code)
        if first is None or first.status_code >= 400:
            return []  # refused even once: invalid, or already used before the scan
        bogus = "NV" + secrets.token_hex(5).upper()
        control = await self._send(inp, prober, bogus)
        if control is None or not self._refused_visibly(first, code, control, bogus):
            return []
        second = await self._send(inp, prober, code)
        if second is None or not all_application(first, control, second):
            # "Unknown code refused" must be the application refusing it, not a 429
            # or a WAF block landing on the control request.
            return []
        if not self._accepted_again(first, second, code, control, bogus):
            return []

        before, after = _amounts(first), _amounts(second)
        moved = {k: (before[k], after[k]) for k in before.keys() & after.keys()
                 if before[k] != after[k]}
        evidence: dict = {
            "field": inp.name,
            "code": _mask(code),
            "first_use": f"HTTP {first.status_code}: accepted",
            "unknown_code": f"HTTP {control.status_code}: refused",
            "second_use": f"HTTP {second.status_code}: accepted, like the first",
            "note": "The same code was accepted a second time, one request after the "
            "other. Confirm whether the benefit was granted twice: re-applying a code to "
            "the same cart can be harmlessly idempotent.",
            "verification": "Check the order, cart or account the requests ran as: was "
            "the discount, credit or reward applied twice? Concurrent redemption (two "
            "requests at once) is not tested by the scanner — test it manually where "
            "the code carries real value.",
        }
        if moved:
            evidence["amounts_changed_again"] = {
                k: {"after_first_use": a, "after_second_use": b}
                for k, (a, b) in sorted(moved.items())
            }
            label = sorted(moved)[0].split("#")[0]
            title = f"Business logic — code in '{inp.name}' redeemed twice ({label} changed again)"
        else:
            title = f"Business logic — single-use code in '{inp.name}' accepted twice"
        return [
            finding_for_input(
                self,
                inp,
                title=title,
                confidence=0.7 if moved else 0.4,
                evidence=evidence,
                remediation=_REUSE_REMEDIATION,
                transaction=second,
                # Acceptance is observed; that the benefit was granted twice is inferred.
                verified=False,
            )
        ]

    @staticmethod
    async def _send(inp: InjectableInput, prober: Prober, value: str) -> HttpTransaction | None:
        res = await prober.send(mutate(inp, value))
        return res.transaction if res.ok else None

    @staticmethod
    def _refused_visibly(
        first: HttpTransaction, code: str, control: HttpTransaction, bogus: str
    ) -> bool:
        """The unknown code drew a refusal the real one did not."""
        f, c = _refusals(first.text, code), _refusals(control.text, bogus)
        if f - c:
            return False  # the "accepted" first use carries a refusal of its own
        return control.status_code >= 400 or bool(c - f)

    @staticmethod
    def _accepted_again(
        first: HttpTransaction, second: HttpTransaction, code: str,
        control: HttpTransaction, bogus: str,
    ) -> bool:
        if second.status_code >= 400:
            return False
        if _refusals(second.text, code) - _refusals(first.text, code):
            return False  # "already used", "limit reached" …
        a, b = normalize(first.text or "", code), normalize(second.text or "", code)
        c = normalize(control.text or "", bogus)
        return ratio(b, a) > ratio(b, c)
