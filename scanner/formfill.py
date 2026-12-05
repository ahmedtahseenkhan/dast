"""Realistic form values — so a probe reaches the code behind a form, not its validator.

When a check injects into one field of a form it sends every *other* field along with
it. Until now those were the fields' HTML defaults, which for a text box is the empty
string. An application that answers "email is required" or "postcode must be five
digits" rejects the request before the handler runs, and the field under test is
never processed: the check reports nothing, and the form reads as clean when it was
never tested. This module picks a value each field will accept, deterministically,
from what the HTML says about it:

* the ``type`` (``email``, ``tel``, ``url``, ``number``, ``date``, ``password`` …);
* ``min`` / ``max`` / ``step``, ``minlength`` / ``maxlength``, and ``pattern`` — a
  value is checked against the pattern, and simple patterns (``\\d{5}``,
  ``[A-Z]{2}[0-9]{4}``) are generated when no stock value fits;
* the field's ``name``, ``id``, ``placeholder``, ``autocomplete`` token and label,
  matched against common field meanings (first name, postcode, phone, company …);
* ``<select>`` options (the selected one, else the first real choice) and checked
  radio buttons.

A default the page already filled in (a hidden CSRF token, a pre-set value) is kept
as it is. Fields that hold secrets or payment data — card numbers, CVV, one-time
codes, CAPTCHA answers — are never invented: a fabricated value there would be wrong
and, for a card number, inappropriate.

Pure; no network. Used by both crawlers when they record a form's inputs, and to
build the URL of a GET form (search, filters) the static crawler submits to discover
result pages — see :func:`get_submission_url` for which forms qualify.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit

from scanner.http_engine.otp import OTP_TOKEN, words

#: Values never invented, whatever the field says about itself. The one-time-code words
#: match as whole tokens only (scanner/http_engine/otp.py): "footprint" is not "otp".
_NEVER = re.compile(
    r"(?i)(card|ccnum|cc[-_\s]?number|cvv|cvc|csc|iban|account[-_\s]?number|routing|"
    + OTP_TOKEN + r"|one[-_\s]?time|captcha|recaptcha|verification[-_\s]?code|pin\b|ssn|"
    r"national[-_\s]?id|passport)"
)

#: Types whose value the page owns or the browser decides.
_KEEP_TYPES = frozenset({"hidden", "submit", "button", "image", "reset", "file"})

#: Words in a GET form's action that mean "this changes something" despite the method.
_UNSAFE_ACTION = re.compile(
    r"(?i)(delete|remove|destroy|drop|purge|logout|log-out|signout|sign-out|"
    r"unsubscribe|deactivate|disable|revoke|cancel|reset|wipe|approve|transfer|pay)"
)

_PASSWORD = "Sc4nner!Passw0rd"

#: (pattern over the field's name/id/placeholder/autocomplete/label, value), first
#: match wins — so the specific meanings come before the general ones.
_BY_MEANING: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(p, re.I), v) for p, v in (
        (r"e-?mail", "scanner@example.com"),
        (r"phone|mobile|\btel\b|msisdn|cell", "+15555550123"),
        (r"first[-_ ]?name|\bfname\b|given[-_ ]?name|forename", "Alex"),
        (r"last[-_ ]?name|\blname\b|surname|family[-_ ]?name", "Taylor"),
        (r"user[-_ ]?name|\blogin\b|\buser\b|nickname|handle", "scanner_user"),
        (r"company|organi[sz]ation|\borg\b|employer|business", "Example Ltd"),
        (r"street|address[-_ ]?(?:line)?1?\b|\baddr\b|address", "1 Example Street"),
        (r"city|town|locality|address[-_ ]?level2", "Springfield"),
        (r"state|province|region|county|address[-_ ]?level1", "CA"),
        (r"zip|post[-_ ]?code|postal", "12345"),
        (r"country", "US"),
        (r"web[-_ ]?site|homepage|\burl\b|\blink\b|\bsite\b", "https://example.com/"),
        # The bare word "name" last among these: "Company name" and "Street name"
        # are a company and a street, not a person.
        (r"full[-_ ]?name|\bname\b|your[-_ ]?name|contact[-_ ]?name", "Alex Taylor"),
        (r"birth|\bdob\b|bday", "1990-01-15"),
        (r"\bdate\b|_date|date_", "2026-01-15"),
        (r"\bage\b", "30"),
        (r"\byear\b", "2026"),
        (r"quantity|\bqty\b|amount|count|\bnum(?:ber)?\b|price|total", "1"),
        (r"search|\bq\b|query|keyword|\bterm\b|\bfind\b", "test"),
        (r"subject|title|headline|topic", "Security scan test"),
        (r"comment|message|\bmsg\b|\bbody\b|description|\bbio\b|feedback|note|text|"
         r"content|details|enquiry|inquiry", "Hello from the security scan."),
    )
)

#: HTML ``autocomplete`` tokens are precise: use them before guessing from names.
_BY_AUTOCOMPLETE: dict[str, str] = {
    "email": "scanner@example.com", "tel": "+15555550123", "given-name": "Alex",
    "family-name": "Taylor", "name": "Alex Taylor", "username": "scanner_user",
    "organization": "Example Ltd", "street-address": "1 Example Street",
    "address-line1": "1 Example Street", "address-level2": "Springfield",
    "address-level1": "CA", "postal-code": "12345", "country": "US",
    "country-name": "United States", "url": "https://example.com/", "bday": "1990-01-15",
    "new-password": _PASSWORD, "current-password": _PASSWORD,
}

_BY_TYPE: dict[str, str] = {
    "email": "scanner@example.com", "tel": "+15555550123", "url": "https://example.com/",
    "password": _PASSWORD, "search": "test", "date": "2026-01-15",
    "datetime-local": "2026-01-15T10:30", "month": "2026-01", "week": "2026-W03",
    "time": "10:30", "color": "#336699",
}


def _attr(field: Mapping[str, Any], key: str) -> str:
    value = field.get(key)
    return "" if value is None else str(value).strip()


def _number(field: Mapping[str, Any]) -> str:
    """A value inside ``min``/``max`` on the ``step`` grid; 1 when unconstrained."""
    def num(key: str) -> float | None:
        try:
            return float(_attr(field, key))
        except ValueError:
            return None

    lo, hi, step = num("min"), num("max"), num("step")
    value = 1.0
    if lo is not None and value < lo:
        value = lo
    if hi is not None and value > hi:
        value = hi if lo is None else lo
    if step and step > 0 and lo is not None:
        value = lo + round((value - lo) / step) * step
    return str(int(value)) if value == int(value) else f"{value:g}"


# ------------------------------------------------------------------ pattern
_CLASS = {r"\d": "0123456789", r"\w": "a", r"\s": " "}


def generate_for_pattern(pattern: str) -> str | None:
    """A string matching a *simple* HTML ``pattern`` — character classes, literals and
    ``{n}``/``{n,m}``/``+``/``*``/``?`` quantifiers. None for anything richer
    (alternation, groups, lookaround): those are checked, never guessed at."""
    if any(c in pattern for c in "|()"):
        return None
    out: list[str] = []
    i = 0
    while i < len(pattern):
        if pattern[i] in "^$":
            i += 1
            continue
        if pattern[i] == "\\" and i + 1 < len(pattern):
            token = pattern[i:i + 2]
            char = _CLASS.get(token, pattern[i + 1])[0]
            i += 2
        elif pattern[i] == "[":
            end = pattern.find("]", i)
            if end == -1:
                return None
            body = pattern[i + 1:end]
            if body.startswith("^"):
                return None
            m = re.match(r"(\w)-\w", body)
            char = m.group(1) if m else (_CLASS.get(body[:2], body[0]) if body else "")
            char = char[0] if char else ""
            i = end + 1
        elif pattern[i] == ".":
            char, i = "a", i + 1
        else:
            char, i = pattern[i], i + 1
        count = 1
        if i < len(pattern) and pattern[i] == "{":
            end = pattern.find("}", i)
            if end == -1:
                return None
            spec = pattern[i + 1:end].split(",")
            try:
                count = int(spec[0])
            except ValueError:
                return None
            i = end + 1
        elif i < len(pattern) and pattern[i] in "+*?":
            count = 0 if pattern[i] in "*?" else 1
            i += 1
        out.append(char * count)
    value = "".join(out)
    try:
        return value if re.fullmatch(pattern, value) else None
    except re.error:
        return None


def _fits(value: str, field: Mapping[str, Any]) -> bool:
    pattern = _attr(field, "pattern")
    if pattern:
        try:
            if not re.fullmatch(pattern, value):
                return False
        except re.error:
            pass
    return True


def _clip(value: str, field: Mapping[str, Any]) -> str:
    try:
        maxlength = int(_attr(field, "maxlength") or 0)
    except ValueError:
        maxlength = 0
    try:
        minlength = int(_attr(field, "minlength") or 0)
    except ValueError:
        minlength = 0
    if maxlength > 0:
        value = value[:maxlength]
    if minlength > len(value):
        value = value + "a" * (minlength - len(value))
    return value


def value_for(field: Mapping[str, Any]) -> str:
    """The value to send for one form field (see the module docstring).

    ``field`` keys (all optional): ``name``, ``type`` (input type, or ``textarea`` /
    ``select``), ``value`` (the HTML default), ``id``, ``placeholder``,
    ``autocomplete``, ``label``, ``pattern``, ``min``, ``max``, ``step``,
    ``minlength``, ``maxlength``, ``options`` (a select's option values),
    ``selected`` (its selected value), ``checked``.
    """
    kind = _attr(field, "type").lower() or "text"
    default = _attr(field, "value")
    if kind in _KEEP_TYPES:
        return default
    if kind == "select":
        if _attr(field, "selected"):
            return _attr(field, "selected")
        options = [str(o) for o in field.get("options") or [] if str(o).strip()]
        return options[0] if options else default
    if kind in {"checkbox", "radio"}:
        return default or "on"
    if default:
        return default
    hint = words(" ".join(_attr(field, k) for k in ("name", "id", "placeholder", "label")))
    if _NEVER.search(hint) or _NEVER.search(_attr(field, "autocomplete")):
        return default

    candidates: list[str] = []
    auto = _attr(field, "autocomplete").lower().split()
    if auto and auto[-1] in _BY_AUTOCOMPLETE:
        candidates.append(_BY_AUTOCOMPLETE[auto[-1]])
    if kind in {"number", "range"}:
        candidates.append(_number(field))
    if kind in _BY_TYPE:
        candidates.append(_BY_TYPE[kind])
    for rx, value in _BY_MEANING:
        if rx.search(hint):
            candidates.append(value)
            break
    candidates.append("Hello from the security scan." if kind == "textarea" else "test")

    for value in candidates:
        value = _clip(value, field)
        if _fits(value, field):
            return value
    generated = generate_for_pattern(_attr(field, "pattern"))
    return _clip(generated, field) if generated is not None else _clip(candidates[0], field)


def fill(fields: list[Mapping[str, Any]]) -> dict[str, str]:
    """``name -> value`` for a form's fields. Radio groups take their checked button
    (else the first); an unchecked checkbox is left out, as a browser would."""
    out: dict[str, str] = {}
    radios_done: set[str] = set()
    submitted = False  # a browser sends only the button that was clicked
    for f in fields:
        name = _attr(f, "name")
        if not name:
            continue
        kind = _attr(f, "type").lower()
        if kind == "radio":
            if name in radios_done:
                continue
            group = [g for g in fields if _attr(g, "name") == name]
            chosen = next((g for g in group if g.get("checked")), group[0])
            out[name] = value_for(chosen)
            radios_done.add(name)
            continue
        if kind == "checkbox" and not f.get("checked"):
            continue
        if kind in {"submit", "image"}:
            if submitted:
                continue
            submitted = True
        if kind in {"button", "reset"}:
            continue
        out[name] = value_for(f)
    return out


def get_submission_url(action: str, method: str, fields: list[Mapping[str, Any]]) -> str | None:
    """The URL a browser would load on submitting this form, when it is safe for the
    crawler to do so: a GET form (search, filters) whose action does not read like a
    state change, with at least one field. POST forms are never submitted by the
    crawler — the checks probe them; submitting one blindly can create real data."""
    if method.upper() != "GET" or _UNSAFE_ACTION.search(action):
        return None
    if any(_attr(f, "type").lower() == "password" for f in fields):
        # A GET form with a password is a sign-in or a password change, never
        # navigation: the crawl submitted DVWA's change-password form with the fill
        # value in both boxes, changed the account's password, and the scan's own
        # re-login then failed (proof run, 2026-11-16).
        return None
    values = {
        k: v for k, v in fill([f for f in fields if _attr(f, "type").lower() != "file"]).items()
    }
    if not values:
        return None
    parts = urlsplit(action)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(values), ""))


__all__ = ["fill", "generate_for_pattern", "get_submission_url", "value_for"]
