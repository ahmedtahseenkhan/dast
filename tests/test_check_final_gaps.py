"""The last-mile checks: ASP.NET cookieless XSS, active deserialization, OTP
brute-force, and business-logic numeric tampering."""

from __future__ import annotations

from urllib.parse import unquote, urlsplit

from detection.checks import (
    ActiveDeserializationCheck,
    AspxCookielessXssCheck,
    BusinessLogicNumericCheck,
    OtpBruteForceCheck,
)
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult, merge_query


# --------------------------------------------------- ASP.NET cookieless XSS (#36)
class _AspxServer:
    """Reflects the cookieless (S(...)) path segment into a link, encoded or not."""

    def __init__(self, encode: bool) -> None:
        self._encode = encode

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        # A real server URL-decodes the path segment before reflecting it into links.
        path = unquote(urlsplit(probe.url).path)
        seg = ""
        if "(S(" in path:
            seg = path.split("(S(", 1)[1].split("))", 1)[0]
        if self._encode:
            seg = seg.replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")
        body = (
            "<html><head><title>ASP.NET</title></head><body>"
            f'<a href="/{seg}/home.aspx">home</a>__VIEWSTATE</body></html>'
        )
        return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {}, body, 1.0))


async def test_cookieless_xss_detected_when_unencoded() -> None:
    findings = await AspxCookielessXssCheck().scan(
        "https://site.example/app/page.aspx", [], _AspxServer(encode=False)
    )
    assert findings and findings[0].check_id == "aspx-cookieless-xss"


async def test_cookieless_xss_not_flagged_when_encoded() -> None:
    findings = await AspxCookielessXssCheck().scan(
        "https://site.example/app/page.aspx", [], _AspxServer(encode=True)
    )
    assert findings == []


# ----------------------------------------------- active deserialization (#54)
def _blob_input() -> InjectableInput:
    # A Java serialized blob carried in a query parameter.
    return InjectableInput(
        url="https://app.example.com/load",
        method="GET",
        location=InputLocation.QUERY,
        name="state",
        example_value="rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA",
    )


class _DeserServer:
    """Returns a deserialization error only when the blob is corrupted (our ZzZz tail)."""

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        url = merge_query(probe.url, probe.params)
        value = probe.params.get("state", "")
        if value.endswith("ZzZz"):
            body = "java.io.StreamCorruptedException: invalid stream header"
        else:
            body = "ok: state loaded"
        return ProbeResult(probe, HttpTransaction("GET", url, 200, {}, body, 1.0))


async def test_active_deser_confirms_live_sink() -> None:
    findings = await ActiveDeserializationCheck().run(_blob_input(), _DeserServer())
    assert findings and findings[0].check_id == "insecure-deserialization-active"


async def test_active_deser_skips_non_serialized_input() -> None:
    plain = InjectableInput(
        url="https://app.example.com/x", method="GET", location=InputLocation.QUERY,
        name="q", example_value="hello",
    )
    assert not ActiveDeserializationCheck().applies_to(plain)


# ------------------------------------------------------- OTP brute-force (#30/#29)
_OTP_FORM = (
    '<form method="post" action="/verify">'
    '<input name="otp"><input name="sid" value="s1"></form>'
)


class _OtpServer:
    def __init__(self, lock_after: int | None) -> None:
        self._n = 0
        self._lock_after = lock_after

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if probe.method == "GET":
            return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {}, _OTP_FORM, 1.0))
        self._n += 1
        if self._lock_after is not None and self._n > self._lock_after:
            body, status = "Too many attempts, try again later", 429
        else:
            body, status = "Invalid code", 200
        return ProbeResult(probe, HttpTransaction("POST", probe.url, status, {}, body, 1.0))


async def test_otp_no_rate_limit_detected() -> None:
    findings = await OtpBruteForceCheck().scan(
        "https://app.example.com/verify", ["https://app.example.com/verify"], _OtpServer(None)
    )
    assert findings and findings[0].check_id == "otp-no-rate-limit"


async def test_otp_with_lockout_not_flagged() -> None:
    findings = await OtpBruteForceCheck().scan(
        "https://app.example.com/verify", ["https://app.example.com/verify"],
        _OtpServer(lock_after=3),
    )
    assert findings == []


# ------------------------------------------------ business-logic numeric (#51)
def _price_input() -> InjectableInput:
    return InjectableInput(
        url="https://shop.example.com/cart",
        method="POST",
        location=InputLocation.BODY,
        name="price",
        example_value="10",
    )


class _ShopServer:
    """Rejects non-numeric input (so it validates) but accepts a negative price."""

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        value = probe.data.get("price", "")
        try:
            float(value)
            body, status = f"cart total updated to {value}", 200
        except ValueError:
            body, status = "invalid: price must be a number", 400
        return ProbeResult(probe, HttpTransaction("POST", probe.url, status, {}, body, 1.0))


async def test_negative_price_accepted_flagged() -> None:
    findings = await BusinessLogicNumericCheck().run(_price_input(), _ShopServer())
    assert findings and findings[0].check_id == "business-logic-numeric-tampering"


async def test_non_money_field_ignored() -> None:
    other = InjectableInput(
        url="https://shop.example.com/x", method="POST", location=InputLocation.BODY,
        name="comment", example_value="5",
    )
    assert not BusinessLogicNumericCheck().applies_to(other)
