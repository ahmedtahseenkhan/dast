"""A one-time-code field is recognised by whole words, never by letters inside a word.

A working sign-in was failed as "the app asked for a one-time code (MFA)": the page an
owner lands on has a dropdown whose options run together as "INSTAGRAMFACEBOOKLINKEDIN"
right before a text field, and "MFA" sat inside it. The same unanchored words were used
by the HTTP login, the form filler and the OTP brute-force check ("footprint" holds
"otp"). Short words now match as whole tokens after camelCase is split, and a form
control next to a field is never read as its label.
"""

from __future__ import annotations

import pytest

from detection.checks.otp_bruteforce import _OTP_FIELD
from scanner.formfill import _NEVER
from scanner.http_engine.otp import names_otp_field, words

CODE_FIELDS = ["otp", "mfa_code", "otpCode", "MFACode", "totp", "2fa-token",
               "Verification code", "one-time code", "two-factor",
               "Enter the code from your authenticator app"]
LOOKALIKES = ["INSTAGRAMFACEBOOKLINKEDIN", "footprint", "hotpink", "shotput",
              "@handle or page name Display name INSTAGRAMFACEBOOKLINKEDIN"]


@pytest.mark.parametrize("text", CODE_FIELDS)
def test_a_code_field_is_recognised(text: str) -> None:
    assert names_otp_field(text)


@pytest.mark.parametrize("text", LOOKALIKES)
def test_letters_inside_a_word_are_not_a_code_field(text: str) -> None:
    assert not names_otp_field(text)
    assert not _OTP_FIELD.search(words(text))
    assert not _NEVER.search(words(text))


def test_the_brute_force_check_still_finds_run_together_names() -> None:
    for name in ("verifyCode", "authCode", "otptoken", "mfaToken", "pin_code", "code"):
        assert _OTP_FIELD.search(words(name)), name
    for name in ("shipping", "csrf_token"):
        assert not _OTP_FIELD.search(words(name)), name


# The page an owner lands on after signing in, as it tripped the check.
_WORKSPACE_PAGE = """
<form><label>New workspace name
<input name="client-name" placeholder="e.g. Acme Coffee Co."></label>
<div><select><option>INSTAGRAM</option><option>FACEBOOK</option><option>LINKEDIN</option></select>
<input placeholder="@handle or page name"><span>Display name</span></div></form>"""
_CODE_PAGE = """
<form><label>Enter the code from your authenticator app <input name="code"></label>
<button type="submit">Verify</button></form>"""
_CAMEL_PAGE = """<form><input name="otpCode"><button type="submit">Continue</button></form>"""


async def test_the_browser_login_reads_the_same_way() -> None:
    playwright = pytest.importorskip("playwright.async_api")
    from scanner.crawler.browser_login import _OUTCOME_JS, _TAG_OTP_JS

    async with playwright.async_playwright() as p:
        try:
            browser = await p.chromium.launch()
        except Exception as exc:  # noqa: BLE001 — no browser installed here
            pytest.skip(f"no browser: {exc}")
        page = await browser.new_page()
        try:
            await page.set_content(_WORKSPACE_PAGE)
            assert (await page.evaluate(_OUTCOME_JS))["otp"] is False
            assert (await page.evaluate(_TAG_OTP_JS, None))["field"] is False
            for html in (_CODE_PAGE, _CAMEL_PAGE):
                await page.set_content(html)
                assert (await page.evaluate(_OUTCOME_JS))["otp"] is True, html
                tagged = await page.evaluate(_TAG_OTP_JS, None)
                assert tagged == {"field": True, "submit": True}, html
        finally:
            await browser.close()
