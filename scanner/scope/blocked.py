"""Say which of an app's own requests the scope gate stopped, and what to do about it.

An app often serves its pages on one origin and its API on another (:3000 + :8000,
app. + api.). Scope is per origin, so until the operator names the second one the
gate refuses the app's calls. Reported by host alone, that read as the scanner
blocking its own target. Origins only, never paths or queries: these strings go into
reports and errors, and a query can carry a token.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from .egress import egress_refusal
from .manager import ScopeManager
from .models import DEFAULT_PORTS, Decision

#: The New scan field an operator adds a blocked origin to.
ORIGINS_FIELD = "Additional in-scope origins"

_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})
_WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_ORIGIN = r"https?://(?:\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::[0-9]{1,5})?"
_ORIGINS = rf"({_ORIGIN}(?:, {_ORIGIN})*)"
#: Our own messages that name blocked origins, matched only from their first character.
#: Further in they quote the target (the alert on its login page), and a target must
#: not be able to put an address on the dashboard's "Add this address" button.
_OFFER_IN_ERROR = re.compile(
    r"authentication_failed: (?:"
    rf"the login request to {_ORIGINS} was blocked by scope, so the password "
    rf"|signing in went on to {_ORIGINS}, which was blocked by scope: "
    rf"|the app's requests to {_ORIGINS} were blocked by scope, which may be why "
    ")"
)
_OFFER_IN_WARNING = re.compile(
    rf"The app's API calls to {_ORIGINS} were blocked by scope, "
    rf"|The target redirected to {_ORIGINS}, which is outside the scan's scope"
    rf"|The pages link to {_ORIGINS}, which is outside this scan's scope"
    rf"|The app's API definition declares endpoints on {_ORIGINS}, which is outside "
)


def origin_of(url: str) -> str:
    """``scheme://host[:port]`` in one spelling, or ``""`` when there is none."""
    try:
        parts = urlsplit(url)
        scheme, host, port = parts.scheme.lower(), parts.hostname, parts.port
    except ValueError:
        return ""
    if scheme not in DEFAULT_PORTS or not host:
        return ""
    host = host.rstrip(".")
    shown = f"[{host}]" if ":" in host else host
    default = port is None or port == DEFAULT_PORTS[scheme]
    return f"{scheme}://{shown}" + ("" if default else f":{port}")


def fixable_by_adding_origin(scope: ScopeManager, url: str) -> bool:
    """Whether naming the URL's origin would let the request through. An excluded
    path and an address the egress policy refuses stay refused whatever is added."""
    if not origin_of(url) or egress_refusal(urlsplit(url).hostname or ""):
        return False
    decision = scope.evaluate(url)
    if decision.allowed:
        return not scope.is_authorized(urlsplit(url).hostname or "")
    return decision.reason != Decision.PATH_EXCLUDED


#: How many skipped same-site origins a crawl keeps to report.
MAX_LINKED_ORIGINS = 10


def note_linked_origin(scope: ScopeManager, seed: str, url: str, found: list[str]) -> None:
    """Add ``url``'s origin to ``found`` when the crawl skipped a link to another
    origin of the same site that naming it would let through: the app's API or
    another of its hosts, which a scan held to its own origins no longer wanders
    onto. Other sites are not this app and are left out."""
    origin = origin_of(url)
    if (
        not origin
        or origin in found
        or len(found) >= MAX_LINKED_ORIGINS
        or origin == origin_of(seed)
        or not same_site(seed, url)
        or not fixable_by_adding_origin(scope, url)
    ):
        return
    found.append(origin)


def same_site(a: str, b: str) -> bool:
    """Same host on any port, or the same registrable domain."""
    from recon.psl import registrable_domain  # here: recon imports this package

    one, two = urlsplit(a).hostname or "", urlsplit(b).hostname or ""
    if one == two:
        return bool(one)
    apex = registrable_domain(one)
    return bool(apex) and apex == registrable_domain(two)


def looks_like_app_api(url: str, page: str, headers: Mapping[str, str]) -> bool:
    """An API call of the app, as opposed to an analytics beacon: on the app's own
    site, or on any domain but carrying a credential or speaking JSON."""
    if same_site(url, page):
        return True
    lower = {k.lower(): v for k, v in headers.items()}
    return "authorization" in lower or any(
        "json" in lower.get(name, "").lower() for name in ("accept", "content-type")
    )


@dataclass(frozen=True)
class BlockedRequest:
    origin: str
    method: str
    resource: str  # Playwright's resource type
    app_api: bool
    after_submit: bool


def how_to_allow(origins: Iterable[str], page: str) -> str:
    """The operator's next step for these blocked origins."""
    page_host = urlsplit(page).hostname or ""
    local: list[str] = []
    addable: list[str] = []
    for origin in dict.fromkeys(origins):
        host = urlsplit(origin).hostname or ""
        (local if host in _LOOPBACK and page_host not in _LOOPBACK else addable).append(origin)
    steps = []
    if addable:
        steps.append(
            f"add {', '.join(addable)} to '{ORIGINS_FIELD}' on New scan, if it belongs to "
            "this app (its API, or the site's other address such as www.) and you are "
            "authorized to test it"
        )
    if local:
        steps.append(
            f"{', '.join(local)} means the scanner's own machine to the scanner's "
            "browser, so build the app with an API address the scanner can reach"
        )
    return "; ".join(steps)


def explain_login_failure(detail: str, blocked: Iterable[BlockedRequest], page: str) -> str:
    """``detail`` with the blocked requests that can explain it. A blocked write to the
    app's API after submit is the login request itself, so it leads the message."""
    calls = [b for b in blocked if b.resource in {"xhr", "fetch", "document"}]
    sent = [
        b.origin for b in calls
        if b.app_api and b.after_submit and b.method in _WRITES and b.resource != "document"
    ]
    if sent:
        named = list(dict.fromkeys(sent))
        return (
            f"the login request to {', '.join(named)} was blocked by scope, so the "
            f"password was probably never checked: {how_to_allow(named, page)}. "
            f"Afterwards {detail}"
        )
    landed = list(dict.fromkeys(
        b.origin for b in calls if b.app_api and b.after_submit and b.resource == "document"
    ))[:5]
    if landed:
        return (
            f"signing in went on to {', '.join(landed)}, which was blocked by scope: "
            f"{how_to_allow(landed, page)}. Afterwards {detail}"
        )
    api = list(dict.fromkeys(b.origin for b in calls if b.app_api))[:5]
    if api:
        return (
            f"the app's requests to {', '.join(api)} were blocked by scope, "
            f"which may be why the login failed: {how_to_allow(api, page)}. "
            f"The scanner saw: {detail}"
        )
    other = list(dict.fromkeys(
        b.origin for b in calls if b.after_submit and b.method in _WRITES
    ))[:5]
    if other:
        return (
            f"{detail}. Requests sent on submit to {', '.join(other)} were also blocked "
            f"by scope: {how_to_allow(other, page)}"
        )
    return detail


def origins_to_offer(seed_url: str, error: str | None, warnings: Iterable[object]) -> list[str]:
    """Blocked origins the dashboard may offer to fill in for the operator.

    Same site only. The messages also name other domains that looked like an API, but
    that can be somebody else's service, and one click should not line it up for
    attack payloads: those are left to be typed deliberately."""
    texts = [(_OFFER_IN_ERROR, error or "")]
    texts += [(_OFFER_IN_WARNING, str(w)) for w in warnings]
    seed = origin_of(seed_url)
    seed_host = urlsplit(seed).hostname or ""
    out: dict[str, None] = {}
    for pattern, text in texts:
        match = pattern.match(text)
        if not match:
            continue
        for value in next(g for g in match.groups() if g).split(", "):
            origin = origin_of(value)
            host = urlsplit(origin).hostname or ""
            if not origin or origin == seed or not same_site(origin, seed):
                continue
            if host in _LOOPBACK and seed_host not in _LOOPBACK:
                continue
            out[origin] = None
    return list(out)[:10]
