"""Additional in-scope origins: the API an app calls on another port or host.

The operator names each one and attests to it with the target. Nothing here is
inferred from what the target serves.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from scanner.scope import ScopeConfig, ScopeRule, origin_of

_LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")


def parse_origin(value: str) -> str:
    """One exact origin, normalised. Raises ValueError with a reason to show."""
    raw = value.strip()
    bad = f"invalid origin {raw!r}"
    if "*" in raw:
        raise ValueError(f"{bad}: wildcards are not accepted, list each origin")
    if re.search(r"[\s\\%]", raw):
        raise ValueError(f"{bad}: enter one address such as https://api.example.com")
    try:
        parts = urlsplit(raw)
        host, port = parts.hostname or "", parts.port
    except ValueError:
        raise ValueError(f"{bad}: the host or port is not valid") from None
    if parts.scheme not in {"http", "https"} or not host:
        raise ValueError(f"{bad}: start with http:// or https://")
    if "@" in parts.netloc:
        raise ValueError("invalid origin: leave out the username and password")
    if port == 0:
        raise ValueError(f"{bad}: the port is not valid")
    if parts.path not in {"", "/"} or "?" in raw or "#" in raw:
        raise ValueError(f"{bad}: use the origin only, {origin_of(raw)}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        labels = host.rstrip(".").split(".")
        # All-numeric but not an address: 127.1, 2130706433 — spellings of an IP
        # that the egress policy would not recognise.
        numeric = re.fullmatch(r"(0x[0-9a-f]+|[0-9]+)", labels[-1])
        if numeric or not all(_LABEL.fullmatch(label) for label in labels):
            raise ValueError(f"{bad}: the host is not valid") from None
    return origin_of(raw)


def _deciding_rule(config: ScopeConfig, origin: str) -> int | None:
    """Index of the rule that decides this origin: the first match, as in evaluate."""
    parts = urlsplit(origin)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    for i, rule in enumerate(config.rules):
        if (
            rule.host_matches(parts.hostname or "")
            and parts.scheme in rule.schemes
            and port in rule.effective_ports()
        ):
            return i
    return None


def _token_path_only(rule: ScopeRule) -> bool:
    """The one-exact-path rule ``_authorize_token_endpoint`` writes."""
    if len(rule.include_paths) != 1:
        return False
    pattern = rule.include_paths[0]
    if not (pattern.startswith("^/") and pattern.endswith("$")):
        return False
    body = pattern[1:-1]
    return body == re.escape(re.sub(r"\\(.)", r"\1", body))


def restriction(config: ScopeConfig, origin: str) -> str | None:
    """Why this origin cannot be added: a hand-written rule limits it to some paths,
    and adding an origin must not quietly undo that."""
    i = _deciding_rule(config, origin)
    if i is None or not config.rules[i].include_paths or _token_path_only(config.rules[i]):
        return None
    return (
        f"{origin} is already limited to {', '.join(config.rules[i].include_paths)} by a "
        "scope rule; change that rule (PUT /scope) to open the whole origin"
    )


def with_origin(config: ScopeConfig, origin: str) -> ScopeConfig:
    """``config`` with the whole origin in scope; ``config`` itself if it already is."""
    parts = urlsplit(origin)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    i = _deciding_rule(config, origin)
    rules = list(config.rules)
    new = ScopeRule(
        host=parts.hostname or "", schemes=frozenset({parts.scheme}), ports=frozenset({port}),
        exclude_paths=() if i is None else rules[i].exclude_paths,
    )
    if i is None:
        rules.append(new)
    elif _token_path_only(rules[i]):
        # First match wins, so the whole-origin rule has to precede the token's.
        rules.insert(i, new)
    else:
        return config
    return ScopeConfig(rules=tuple(rules))
