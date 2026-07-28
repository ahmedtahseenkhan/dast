"""XSS context classifier and break-out payloads.

The classifier decides which break-out to send; the break-out's proof decides
whether anything is reported. Both are tested here in isolation because a
misclassification is a silent false negative and a weak proof is a false positive —
and the safe-corpus test at the bottom is the one that must never regress.
"""

from __future__ import annotations

import pytest

from detection.payloads.xss_context import (
    Context,
    breakouts,
    broke_out,
    find_reflections,
    polyglot,
    polyglot_broke_out,
)

TOKEN = "dastx0123456789"


def _context(template: str) -> Context:
    """Place the marker into a page template and classify where it landed."""
    body = template.replace("MARK", TOKEN)
    reflections = find_reflections(body, TOKEN)
    assert reflections, f"marker not found in: {template}"
    return reflections[0].context


# ---------------------------------------------------------------- classification
@pytest.mark.parametrize(
    ("template", "expected"),
    [
        ("<html><body>Results for MARK</body></html>", Context.HTML_TEXT),
        ("<div>MARK</div>", Context.HTML_TEXT),
        ('<input type="text" value="MARK">', Context.ATTR_DOUBLE_QUOTED),
        ("<input type='text' value='MARK'>", Context.ATTR_SINGLE_QUOTED),
        ("<input value=MARK>", Context.ATTR_UNQUOTED),
        ('<a href="MARK">x</a>', Context.URL_ATTR),
        ("<script>var q = \"MARK\";</script>", Context.JS_STRING_DOUBLE),
        ("<script>var q = 'MARK';</script>", Context.JS_STRING_SINGLE),
        ("<script>var q = `MARK`;</script>", Context.JS_TEMPLATE),
        ("<script>doThing(MARK);</script>", Context.JS_BLOCK),
        ("<style>.x { color: MARK; }</style>", Context.CSS),
        ("<!-- MARK -->", Context.HTML_COMMENT),
    ],
)
def test_context_is_classified(template: str, expected: Context) -> None:
    assert _context(template) == expected


def test_script_content_is_not_read_as_html() -> None:
    """A '<' inside a JS string must not be mistaken for a tag start."""
    body = f'<script>var html = "<div>{TOKEN}</div>";</script>'
    assert find_reflections(body, TOKEN)[0].context == Context.JS_STRING_DOUBLE


def test_closed_script_does_not_leak_into_later_text() -> None:
    body = f"<script>var a=1;</script><p>{TOKEN}</p>"
    assert find_reflections(body, TOKEN)[0].context == Context.HTML_TEXT


def test_js_string_state_survives_escaped_quote() -> None:
    """An escaped quote inside the string must not be read as closing it."""
    body = f'<script>var q = "he said \\"hi\\" to {TOKEN}";</script>'
    assert find_reflections(body, TOKEN)[0].context == Context.JS_STRING_DOUBLE


def test_multiple_distinct_contexts_are_all_found() -> None:
    body = f"<p>{TOKEN}</p><input value='{TOKEN}'><script>x={TOKEN}</script>"
    contexts = {r.context for r in find_reflections(body, TOKEN)}
    assert contexts == {
        Context.HTML_TEXT,
        Context.ATTR_SINGLE_QUOTED,
        Context.JS_BLOCK,
    }


def test_repeated_same_context_is_deduplicated() -> None:
    body = f"<p>{TOKEN}</p> and again <p>{TOKEN}</p>"
    assert len(find_reflections(body, TOKEN)) == 1


# ------------------------------------------------------- break-out proofs (positive)
def _reflect_into(template: str, payload: str) -> str:
    """Simulate a vulnerable app: it echoes the payload into the template unencoded."""
    return template.replace("MARK", payload)


@pytest.mark.parametrize(
    "template",
    [
        "<div>MARK</div>",
        '<input value="MARK">',
        "<input value='MARK'>",
        "<input value=MARK>",
        '<a href="MARK">x</a>',
        '<script>var q = "MARK";</script>',
        "<script>var q = 'MARK';</script>",
        "<script>var q = `MARK`;</script>",
        "<script>doThing(MARK);</script>",
        "<style>.x { color: MARK; }</style>",
        "<!-- MARK -->",
    ],
)
def test_breakout_is_detected_when_app_is_vulnerable(template: str) -> None:
    reflection = find_reflections(template.replace("MARK", TOKEN), TOKEN)[0]
    options = breakouts(reflection, TOKEN)
    assert options, reflection.context
    # An unencoded app echoes the break-out verbatim → its proof must be present.
    vulnerable_body = _reflect_into(template, options[0].payload)
    assert broke_out(options[0], vulnerable_body), reflection.context


# ------------------------------------------------------- break-out proofs (negative)
def _html_encode(text: str) -> str:
    from html import escape

    return escape(text, quote=True)


@pytest.mark.parametrize(
    "template",
    [
        "<div>MARK</div>",
        '<input value="MARK">',
        "<input value='MARK'>",
        "<style>.x { color: MARK; }</style>",
        "<!-- MARK -->",
    ],
)
def test_html_encoding_defeats_the_breakout(template: str) -> None:
    """An app that entity-encodes the break-out characters is doing its job and must
    never be flagged. This is the property that keeps false positives at zero.

    URL_ATTR is deliberately excluded: HTML-encoding does *not* defend a
    ``javascript:`` href — the browser still runs it on click — so its defence is
    scheme filtering, tested separately below.
    """
    reflection = find_reflections(template.replace("MARK", TOKEN), TOKEN)[0]
    for option in breakouts(reflection, TOKEN):
        safe_body = _reflect_into(template, _html_encode(option.payload))
        assert not broke_out(option, safe_body), (reflection.context, option.payload)


@pytest.mark.parametrize(
    "defended",
    [
        '<a href="/redirect?to=javascript%3Aalert(1)//dastx0123456789">x</a>',  # colon encoded
        '<a href="/javascript:alert(1)//dastx0123456789">x</a>',  # forced to a path
        '<a href="">x</a>',  # scheme rejected, value dropped
    ],
)
def test_url_attr_is_not_flagged_when_the_scheme_is_neutralised(defended: str) -> None:
    """A javascript: href is exploitable only if it survives at the *start* of the
    value with its colon intact. The common defences — url-encoding the colon,
    prefixing a path, dropping the value — must all read as safe."""
    reflection = find_reflections('<a href="dastx0123456789">x</a>', TOKEN)[0]
    for option in breakouts(reflection, TOKEN):
        assert not broke_out(option, defended), option.payload


def test_js_string_backslash_escape_is_not_a_breakout() -> None:
    """If the app backslash-escapes our quote, the string is not broken and there is
    no injection — must not be flagged."""
    reflection = find_reflections(
        f'<script>var q="{TOKEN}";</script>', TOKEN
    )[0]
    option = breakouts(reflection, TOKEN)[0]
    # The app escapes the closing quote our payload carried.
    escaped = option.payload.replace('"', '\\"')
    safe_body = f'<script>var q="{escaped}";</script>'
    assert not broke_out(option, safe_body)


def test_two_breakouts_are_structurally_different() -> None:
    """The verification pass relies on the second payload not being the first."""
    reflection = find_reflections(f"<div>{TOKEN}</div>", TOKEN)[0]
    first, second = breakouts(reflection, TOKEN)[:2]
    assert first.payload != second.payload


# ------------------------------------------------------------------------ polyglot
def test_polyglot_breaks_html_and_attribute_contexts() -> None:
    for template in ["<div>MARK</div>", '<input value="MARK">', "<input value='MARK'>"]:
        body = _reflect_into(template, polyglot(TOKEN))
        assert polyglot_broke_out(TOKEN, body), template


def test_polyglot_is_defeated_by_encoding() -> None:
    body = _reflect_into('<input value="MARK">', _html_encode(polyglot(TOKEN)))
    assert not polyglot_broke_out(TOKEN, body)
