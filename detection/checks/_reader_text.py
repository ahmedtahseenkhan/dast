"""The text of a response as its reader sees it.

Several passive checks look for things a server *says* — an error message, a stack
trace's file path, an internal address — by matching patterns against the raw body.
In a modern page the raw body is mostly not what the server said to the reader:

* script and style blocks (bundled framework code, i18n strings, source maps);
* attribute values (``href="/home/…"``, ``src=…``, ``data-*``), which are URLs and
  configuration, not text;
* comments.

"Warning: this cannot be undone" in a dialog's prose, ``/home/`` in a navigation
link, or ``10.15.7.2`` in a user-agent table matched as an error, a path and an
internal IP. :func:`reader_text` gives those checks the part that is actually text:
for HTML, what is outside scripts, styles, templates and comments, with the tags
(and their attributes) removed and entities decoded; for a plain-text, JSON or XML
response, the body itself (an API error that carries a stack trace says it there);
for JavaScript, CSS, fonts, images and other binary types, nothing.

Checks for *secrets* deliberately do not use this: a key shipped inside a JS bundle
is exposed, wherever in the response it sits.
"""

from __future__ import annotations

import re
from html import unescape

from scanner.transport import HttpTransaction

_HIDDEN_BLOCKS = re.compile(
    r"<(script|style|template|noscript|svg)\b[^>]*>.*?</\1\s*>", re.IGNORECASE | re.DOTALL
)
_COMMENTS = re.compile(r"<!--.*?-->", re.DOTALL)
#: Block-level tags end a run of text; replaced by a line break so the end of one
#: paragraph does not run into the next ("/var/www/app" + "Next" → one "path").
_BLOCK_TAGS = re.compile(
    r"</?(?:p|div|br|hr|li|ul|ol|dl|dd|dt|tr|td|th|table|thead|tbody|h[1-6]|section|"
    r"article|header|footer|nav|main|aside|pre|blockquote|form|label|option|select|"
    r"button|figure|figcaption|title|body|html|head)\b[^>]*>",
    re.IGNORECASE,
)
_TAGS = re.compile(r"<[^>]*>")
#: Bodies read as-is: they are the message.
_TEXTUAL = ("text/plain", "json", "xml")
#: Bodies that are never a server's message to a reader.
_NOT_TEXT = ("javascript", "ecmascript", "text/css", "font/", "image/", "audio/", "video/",
             "application/octet-stream", "application/wasm", "application/pdf")


def _content_type(tx: HttpTransaction) -> str:
    for name, value in (tx.response_headers or {}).items():
        if name.lower() == "content-type":
            return value.lower()
    return ""


_ELEMENT = re.compile(r"<[a-zA-Z][\w-]*(?:\s[^>]*)?/?>")


def _looks_like_html(body: str) -> bool:
    """For a response with no Content-Type: markup if it carries an element tag."""
    return bool(_ELEMENT.search(body[:2048]))


def reader_text(tx: HttpTransaction) -> str:
    """See the module docstring."""
    body = tx.text or ""
    if not body:
        return ""
    ctype = _content_type(tx)
    if any(t in ctype for t in _NOT_TEXT):
        return ""
    is_html = "html" in ctype or (not ctype and _looks_like_html(body))
    if not is_html:
        if any(t in ctype for t in _TEXTUAL) or not ctype:
            return body
        return ""
    text = _HIDDEN_BLOCKS.sub("\n", body)
    text = _COMMENTS.sub("\n", text)
    text = _BLOCK_TAGS.sub("\n", text)
    # Inline tags go with nothing in their place, so that markup inside a message
    # ("<b>Warning</b>: … in <b>/var/www/a.php</b> on line <b>3</b>") reads whole.
    text = _TAGS.sub("", text)
    return unescape(text)


#: A hidden block's opening tag, kept apart from what it contains.
_HIDDEN_BLOCK_PARTS = re.compile(
    r"<(script|style|template|noscript|svg)\b([^>]*)>.*?</\1\s*>", re.IGNORECASE | re.DOTALL
)


def page_markup(tx: HttpTransaction) -> str:
    """An HTML response's markup without the contents of its scripts, styles,
    templates and comments, for checks that read tags (forms, resource elements). A
    string such as ``"<img src='http://…'>"`` inside a script is code, not an element
    of the page; the ``<script src=…>`` tag itself is one, and stays — dropping it
    with its contents hid every plain-HTTP script from the mixed-content check.
    Empty for anything that is not HTML."""
    body = tx.text or ""
    ctype = _content_type(tx)
    if not body or not ("html" in ctype or (not ctype and _looks_like_html(body))):
        return ""
    return _COMMENTS.sub(" ", _HIDDEN_BLOCK_PARTS.sub(r"<\1\2></\1>", body))


__all__ = ["page_markup", "reader_text"]
