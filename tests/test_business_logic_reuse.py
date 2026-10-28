"""Single-use code reuse: a recorded coupon redeemed twice, one request after the other.
Raised only when the endpoint visibly refuses an unknown code yet accepts the real one
a second time — never because a page merely answered."""

from __future__ import annotations

import json

import pytest

from detection.checks import BusinessLogicReuseCheck
from detection.engine import RiskClass
from detection.orchestrator import build_default_engine
from reports.executive import category_for
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

L = InputLocation
CODE = "SAVE10"
# Every HTML page carries Bootstrap's validation class, accepted or not.
_TEMPLATE = '<form><div class="invalid-feedback">Please check the code.</div></form>'
_ENGLISH = {"invalid": "Invalid coupon code.", "used": "This coupon has already been used.",
            "applied": "Coupon {code} applied."}
# No phrase the check knows: refusals can only be told apart by how the page looks.
_SPANISH = {"invalid": "Código de cupón desconocido.", "used": "Este cupón ya fue utilizado.",
            "applied": "Cupón {code} aplicado."}


class _Shop:
    """A cart that applies one known coupon. Each knob is a way real carts behave."""

    def __init__(self, *, code: str = CODE, single_use: bool = False, stacks: bool = True,
                 used_before: int = 0, refuse_status: int = 200, used_status: int = 200,
                 as_json: bool = False, blind: bool = False,
                 words: dict[str, str] | None = None) -> None:
        self.code, self.single_use, self.stacks = code, single_use, stacks
        self.redeemed = used_before
        self.refuse_status, self.used_status = refuse_status, used_status
        self.as_json, self.blind = as_json, blind
        self.words = words or _ENGLISH
        self.total = 100.0
        self.sent: list[str] = []

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        text = " ".join([*probe.params.values(), *probe.data.values(), probe.content or ""])
        self.sent.append(text)
        if self.blind:
            status, ok, msg = 200, True, "Thanks! Your request was received."
        elif self.code not in text:
            status, ok, msg = self.refuse_status, False, self.words["invalid"]
        elif self.single_use and self.redeemed:
            status, ok, msg = self.used_status, False, self.words["used"]
        else:
            if self.stacks or not self.redeemed:
                self.total -= 10
            self.redeemed += 1
            status, ok, msg = 200, True, self.words["applied"].format(code=self.code)
        if self.as_json:
            body = json.dumps({"success": ok, "message": msg, "cart": {"total": self.total}})
            ctype = "application/json"
        else:
            # A success shows the order summary; a refusal shows an alert box.
            block = (f"<p>{msg}</p><table class='summary'><tr><td>-10.00</td></tr>"
                     "<tr><td>Free delivery</td></tr></table>") if ok else (
                     f"<div class='alert alert-danger' role='alert'>{msg}</div>")
            body = (f"<html><body>{_TEMPLATE}{block}<p>Total: {self.total:.2f}</p>"
                    "</body></html>")
            ctype = "text/html; charset=utf-8"
        tx = HttpTransaction(method=probe.method, url=probe.url, status_code=status,
                             response_headers={"content-type": ctype}, text=body,
                             elapsed_ms=5.0, request_body=probe.content)
        return ProbeResult(request=probe, transaction=tx)


def _inp(name: str = "coupon_code", value: str = CODE, *, path: str = "/cart/apply",
         method: str = "POST", location: InputLocation = L.BODY) -> InjectableInput:
    return InjectableInput(url=f"https://shop.example.com{path}", method=method,
                           location=location, name=name, example_value=value)


async def _run(shop: _Shop, inp: InjectableInput | None = None,
               check: BusinessLogicReuseCheck | None = None):  # type: ignore[no-untyped-def]
    return await (check or BusinessLogicReuseCheck()).run(inp or _inp(), shop)


# ------------------------------------------------------------------ findings
async def test_a_code_that_stacks_is_reported_with_the_amount_that_moved() -> None:
    shop = _Shop(stacks=True)
    (f,) = await _run(shop)
    assert f.check_id == "business-logic-single-use-reuse" and f.cwe == "CWE-837"
    assert not f.verified and f.confidence == 0.7 and f.severity.value == "medium"
    assert "total changed again" in f.title
    assert f.evidence["amounts_changed_again"] == {
        "total#0": {"after_first_use": "90.00", "after_second_use": "80.00"}
    }
    assert len(shop.sent) == 3                       # real, unknown, real — nothing more
    assert f.transaction is not None and "applied" in f.transaction.text


async def test_an_idempotent_reapply_is_reported_at_low_confidence() -> None:
    (f,) = await _run(_Shop(stacks=False))
    assert f.confidence == 0.4 and "amounts_changed_again" not in f.evidence
    assert "accepted twice" in f.title


async def test_the_code_is_masked_in_the_evidence() -> None:
    (f,) = await _run(_Shop())
    assert f.evidence["code"] == "SA****"
    assert CODE not in json.dumps(f.evidence)


async def test_json_api_with_a_pointer_field() -> None:
    shop = _Shop(as_json=True, refuse_status=400)
    (f,) = await _run(shop, _inp("/coupon", location=L.JSON_POINTER))
    assert f.evidence["amounts_changed_again"]["cart.total"] == {
        "after_first_use": "90.0", "after_second_use": "80.0"}


async def test_a_refusal_word_inside_the_code_does_not_hide_the_flaw() -> None:
    # "FAILED10" spells a refusal phrase; it is cut out before phrases are counted.
    (f,) = await _run(_Shop(code="FAILED10"), _inp(value="FAILED10"))
    assert f.check_id == "business-logic-single-use-reuse"


# ------------------------------------------------------------------ clean
@pytest.mark.parametrize("used_status", [200, 409])
async def test_single_use_enforced_is_clean(used_status: int) -> None:
    shop = _Shop(single_use=True, used_status=used_status)
    assert await _run(shop) == [] and len(shop.sent) == 3


async def test_a_refusal_in_words_the_check_does_not_know_is_still_a_refusal() -> None:
    # The second use comes back HTTP 200 in Spanish: it looks like the refusal of the
    # unknown code, not like the first acceptance.
    shop = _Shop(single_use=True, refuse_status=400, words=_SPANISH)
    assert await _run(shop) == [] and len(shop.sent) == 3
    assert len(await _run(_Shop(refuse_status=400, words=_SPANISH))) == 1


async def test_a_code_used_before_the_scan_is_not_mistaken_for_acceptance() -> None:
    # "already used" (HTTP 200) and "invalid" are both refusals: nothing to compare.
    shop = _Shop(single_use=True, used_before=1)
    assert await _run(shop) == [] and len(shop.sent) == 2


async def test_a_code_refused_with_an_error_status_stops_at_once() -> None:
    shop = _Shop(single_use=True, used_before=1, used_status=410)
    assert await _run(shop) == [] and len(shop.sent) == 1


async def test_an_endpoint_that_answers_every_code_alike_proves_nothing() -> None:
    shop = _Shop(blind=True)
    assert await _run(shop) == [] and len(shop.sent) == 2


async def test_each_field_is_tested_once_per_scan() -> None:
    check, shop = BusinessLogicReuseCheck(), _Shop()
    assert len(await _run(shop, check=check)) == 1
    assert await _run(shop, check=check) == [] and len(shop.sent) == 3


# ---------------------------------------------------------------- targeting
@pytest.mark.parametrize(
    ("inp", "expected"),
    [
        (_inp("coupon_code"), True),
        (_inp("/order/voucher", location=L.JSON_POINTER), True),
        (_inp("giftCard"), True),
        (_inp("code", path="/cart/apply-coupon"), True),
        (_inp("code", path="/account/verify"), False),        # an OTP, not a coupon
        (_inp("promo", method="GET", location=L.QUERY), False),  # a listing filter
        (_inp("coupon", value="test"), False),                # the scanner's own filler
        (_inp("coupon", value=""), False),
        (_inp("promo_amount", value="5"), False),             # an amount, not a code
        (_inp("gift_card_balance", value="25"), False),
        (_inp("coupon", location=L.HEADER), False),
    ],
)
def test_applies_only_to_recorded_codes_on_writes(inp: InjectableInput, expected: bool) -> None:
    assert BusinessLogicReuseCheck().applies_to(inp) is expected


# ------------------------------------------------------------- registration
def test_registered_only_with_destructive_checks_on() -> None:
    on = build_default_engine(oast=None, allow_destructive=True)
    off = build_default_engine(oast=None)
    assert any(isinstance(c, BusinessLogicReuseCheck) for c in on.active_checks)
    assert not any(isinstance(c, BusinessLogicReuseCheck) for c in off.active_checks)
    light = build_default_engine(oast=None, allow_destructive=True, profile="light")
    assert not any(isinstance(c, BusinessLogicReuseCheck) for c in light.active_checks)


def test_metadata() -> None:
    check = BusinessLogicReuseCheck()
    assert check.risk_class is RiskClass.DESTRUCTIVE
    assert check.cvss.vector == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N"
    assert check.cvss.score == 4.3
    assert category_for(check.check_id).key == "business-logic"


# ---------------------------------------------------------------- end to end
class _ApiShop:
    """A JSON cart API that matches the code exactly, as a real one would — so the
    other checks' payloads ("SAVE10'", "<script>…") are just unknown codes."""

    def __init__(self, *, single_use: bool) -> None:
        self.single_use, self.redeemed, self.total = single_use, 0, 100.0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        try:
            body = json.loads(probe.content or "{}")
        except ValueError:
            body = {}
        code = body.get("code") if isinstance(body, dict) else None
        if probe.method != "POST" or not probe.url.endswith("/api/cart/coupon"):
            status, out = 404, {"error": "not found"}
        elif code != CODE:
            status, out = 400, {"success": False, "error": "Invalid coupon code"}
        elif self.single_use and self.redeemed:
            status, out = 409, {"success": False, "error": "Coupon already redeemed"}
        else:
            self.redeemed += 1
            self.total -= 10
            status, out = 200, {"success": True, "cart": {"id": "c-1", "total": self.total}}
        tx = HttpTransaction(method=probe.method, url=probe.url, status_code=status,
                             response_headers={"content-type": "application/json"},
                             text=json.dumps(out), elapsed_ms=5.0, request_body=probe.content)
        return ProbeResult(request=probe, transaction=tx)


_HAR = {"log": {"entries": [{
    "request": {
        "method": "POST", "url": "https://shop.example.com/api/cart/coupon", "headers": [],
        "postData": {"mimeType": "application/json",
                     "text": json.dumps({"code": CODE, "cartId": "c-1"})},
    },
    "response": {"status": 200, "headers": [],
                 "content": {"mimeType": "application/json", "text": "{}"}},
}]}}


@pytest.mark.parametrize("single_use", [False, True])
async def test_a_recorded_coupon_through_the_whole_destructive_scan(single_use: bool) -> None:
    from scanner.importers.har import parse_har

    imported = parse_har(_HAR, base_url="https://shop.example.com/")
    engine = build_default_engine(oast=None, allow_destructive=True)
    shop = _ApiShop(single_use=single_use)
    findings = await engine.run(shop, imported.inputs, imported.endpoints)
    reuse = [f for f in findings if f.check_id == "business-logic-single-use-reuse"]
    if single_use:
        # Enforced: whichever request redeemed it first, every later one was refused.
        assert reuse == [] and shop.redeemed == 1
    else:
        (f,) = reuse
        assert f.cvss is not None and f.cvss.score == 4.3   # stamped by the engine
        assert "cart.total" in f.evidence["amounts_changed_again"]
