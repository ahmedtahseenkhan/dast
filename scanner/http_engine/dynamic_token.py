"""Authenticated scanning against an API that mints its own short-lived tokens.

OAuth2 covers the standardised case. A great many real APIs do not use it: they have
a bespoke login endpoint that takes some JSON and returns a token in some field, and
that token expires in fifteen minutes. A scan configured with a token pasted by hand
starts authenticated and finishes logged out — and because a logged-out API answers
``401`` to everything, the second half of the scan tests nothing and the report is
indistinguishable from a clean one.

This module is the general form of that exchange, configured rather than coded:

  * **the request** — URL, method, headers and body, so any shape of login endpoint
    can be described (``{"user": …, "pass": …}``, a form post, a header-only call);
  * **the extraction** — where in the response the token is: a dot path into JSON
    (``data.access_token``), an XPath into XML, a response header, or the whole body;
  * **the application** — where the token goes on every scan request: a header (with
    an optional ``Bearer `` prefix), a query parameter, or a cookie;
  * **the interval** — how often to mint a fresh one.

It implements the same three methods as :class:`~scanner.http_engine.oauth.OAuth2Authenticator`
— ``authenticate``, ``reauthenticate``, ``needs_refresh`` — so it satisfies the
``Reauthenticator`` protocol and the existing ``SessionKeeper`` refreshes it on a
mid-scan ``401`` with no changes at all.

Safety: the token endpoint is fetched through the **scope-guarded engine**, like
every other request, so configuring one cannot widen what the scanner may touch. The
token value itself is never returned in an ``AuthResult`` detail, never audited and
never logged — only where it was placed and how long it is good for.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

from scanner.scope import ScopeError

from .auth import AuthResult
from .engine import GuardedHttpEngine

#: Where a token can be read from in the auth service's response.
EXTRACT_KINDS = ("json", "xpath", "header", "body")

#: Where a token can be placed on every subsequent scan request.
APPLY_LOCATIONS = ("header", "query", "cookie")

#: Bounds on the re-fetch interval. Below a minute the token endpoint is being
#: hammered; a day is longer than any scan. Default is 55 minutes, matching the
#: common one-hour token lifetime with headroom.
MIN_REFRESH_SECONDS = 60
MAX_REFRESH_SECONDS = 86_400
DEFAULT_REFRESH_SECONDS = 3_300


@dataclass(frozen=True)
class DynamicTokenConfig:
    """How to obtain a token, read it out, and carry it.

    ``cookie_domain`` matters when ``apply_location`` is ``cookie``: a credential
    cookie with no domain is attached to every host the engine talks to, so the
    caller sets it to the scan's target host.
    """

    token_url: str
    method: str = "POST"
    headers: dict[str, str] = field(default_factory=dict)
    #: Request body, sent verbatim. JSON or form-encoded — say which via
    #: ``Content-Type`` in ``headers``; JSON is assumed when the body parses as JSON.
    body: str = ""
    #: How to read the token out of the response.
    extract_kind: str = "json"
    #: For ``json``: a dot path (``data.access_token``). For ``xpath``: an XPath.
    #: For ``header``: the header name. For ``body``: ignored — the whole body is
    #: the token, which is what a plain-text token endpoint returns.
    extract_expr: str = ""
    apply_location: str = "header"
    apply_name: str = "Authorization"
    #: Prepended to the token when applying it — ``"Bearer "`` for a bearer header.
    apply_prefix: str = "Bearer "
    refresh_every_s: int = DEFAULT_REFRESH_SECONDS
    cookie_domain: str = ""

    def __post_init__(self) -> None:
        if not self.token_url.strip():
            raise ValueError("a dynamic token needs the URL of the service that issues it")
        if self.extract_kind not in EXTRACT_KINDS:
            raise ValueError(
                f"unsupported token extraction '{self.extract_kind}'; "
                f"use one of {EXTRACT_KINDS}"
            )
        if self.apply_location not in APPLY_LOCATIONS:
            raise ValueError(
                f"unsupported token location '{self.apply_location}'; "
                f"use one of {APPLY_LOCATIONS}"
            )
        if not self.apply_name.strip():
            raise ValueError("a dynamic token needs the header, parameter or cookie name")
        if self.extract_kind in {"json", "xpath", "header"} and not self.extract_expr.strip():
            raise ValueError(
                f"token extraction '{self.extract_kind}' needs an expression saying "
                "where in the response the token is"
            )
        if not MIN_REFRESH_SECONDS <= self.refresh_every_s <= MAX_REFRESH_SECONDS:
            raise ValueError(
                f"refresh interval must be between {MIN_REFRESH_SECONDS} and "
                f"{MAX_REFRESH_SECONDS} seconds"
            )


def extract_token(config: DynamicTokenConfig, body: str, headers: dict[str, str]) -> str | None:
    """Pull the token out of the auth service's response, or None if it is not there."""
    kind = config.extract_kind
    if kind == "body":
        return body.strip() or None
    if kind == "header":
        wanted = config.extract_expr.strip().lower()
        for name, value in headers.items():
            if name.lower() == wanted:
                return value.strip() or None
        return None
    if kind == "json":
        return _from_json_path(body, config.extract_expr)
    return _from_xpath(body, config.extract_expr)


def _from_json_path(body: str, path: str) -> str | None:
    """Follow a dot path (``data.access_token``, ``result.0.token``) into a JSON body.

    Deliberately not a full JSONPath: the dot form is what people actually write, and
    a numeric segment indexes a list so array responses work.
    """
    try:
        node: Any = json.loads(body)
    except ValueError:
        return None
    for segment in path.strip().strip(".").split("."):
        if not segment:
            continue
        if isinstance(node, list) and segment.isdigit():
            index = int(segment)
            if index >= len(node):
                return None
            node = node[index]
        elif isinstance(node, dict) and segment in node:
            node = node[segment]
        else:
            return None
    if isinstance(node, (dict, list)) or node is None:
        return None
    return str(node).strip() or None


def _from_xpath(body: str, expr: str) -> str | None:
    """Evaluate an XPath against an XML response (a SOAP-ish token service).

    Parsed with lxml — already a dependency, and unlike ElementTree it supports real
    XPath rather than a subset, so an expression copied from the API's own docs
    works. The parser is hardened because this response comes off the network:
    entity resolution and network access are off, so a token endpoint that returns a
    hostile or accidentally entity-laden document cannot turn our own credential
    fetch into an XXE against the scanner.
    """
    try:
        from lxml import etree

        parser = etree.XMLParser(
            resolve_entities=False, no_network=True, huge_tree=False, recover=False
        )
        root = etree.fromstring(body.encode("utf-8", errors="replace"), parser=parser)
    except Exception:  # noqa: BLE001 — a malformed response is data, not a crash
        return None
    try:
        found = root.xpath(expr)
    except Exception:  # noqa: BLE001 — a bad expression is user input, not a crash
        return None
    if isinstance(found, list):
        if not found:
            return None
        first = found[0]
        text = first if isinstance(first, str) else (getattr(first, "text", "") or "")
    else:
        text = str(found)
    return text.strip() or None


class DynamicTokenAuthenticator:
    """Fetches a token from a configured endpoint and keeps it fresh for the scan.

    Mirrors :class:`~scanner.http_engine.oauth.OAuth2Authenticator`'s contract so the
    session keeper and the worker's refresh timer treat the two identically.
    """

    def __init__(self, config: DynamicTokenConfig) -> None:
        self._config = config
        self._expires_at: float | None = None
        #: Whether a token is currently installed — for coverage reporting, never the
        #: token itself.
        self.installed = False

    async def authenticate(self, engine: GuardedHttpEngine) -> AuthResult:
        return await self._fetch(engine)

    async def reauthenticate(self, engine: GuardedHttpEngine) -> bool:
        result = await self._fetch(engine)
        return result.success

    def needs_refresh(self, *, now: float | None = None) -> bool:
        if self._expires_at is None:
            return False
        return (now if now is not None else time.monotonic()) >= self._expires_at

    async def _fetch(self, engine: GuardedHttpEngine) -> AuthResult:
        cfg = self._config
        kwargs: dict[str, Any] = {"headers": dict(cfg.headers)}
        if cfg.body:
            kwargs["content"] = cfg.body
            kwargs["headers"].setdefault("Content-Type", _content_type_for(cfg.body))
        try:
            resp = await engine.request(cfg.method.upper(), cfg.token_url, **kwargs)
        except ScopeError as exc:
            return AuthResult(
                success=False, status_code=None, cookies_captured=[],
                detail=(
                    f"the token service {cfg.token_url} was refused by the scope gate "
                    f"({exc.reason}). Add its host to the scan's scope and authorize "
                    "it — an auth service is often a separate host from the target "
                    "and must be permitted explicitly."
                ),
            )
        except Exception as exc:  # noqa: BLE001 — a transport failure is data
            return AuthResult(
                success=False, status_code=None, cookies_captured=[],
                detail=f"token request failed: {type(exc).__name__}: {exc}",
            )

        if resp.status_code >= 400:
            return AuthResult(
                success=False, status_code=resp.status_code, cookies_captured=[],
                detail=(
                    f"the token service returned {resp.status_code}. Check the "
                    "request body and headers it expects."
                ),
            )

        headers = {k: v for k, v in resp.headers.items()}
        token = extract_token(cfg, resp.text, headers)
        if not token:
            return AuthResult(
                success=False, status_code=resp.status_code, cookies_captured=[],
                detail=(
                    f"the token service answered {resp.status_code} but no token was "
                    f"found at {cfg.extract_kind} '{cfg.extract_expr}'. Check where in "
                    "the response the token actually is."
                ),
            )

        self._install(engine, token)
        self._expires_at = time.monotonic() + float(cfg.refresh_every_s)
        self.installed = True
        # The token itself never appears here: this detail reaches the audit log and
        # the scan record.
        return AuthResult(
            success=True, status_code=resp.status_code, cookies_captured=[],
            detail=(
                f"token acquired and sent as {cfg.apply_location} '{cfg.apply_name}'; "
                f"refreshing every {cfg.refresh_every_s}s"
            ),
        )

    def _install(self, engine: GuardedHttpEngine, token: str) -> None:
        cfg = self._config
        value = f"{cfg.apply_prefix}{token}" if cfg.apply_prefix else token
        if cfg.apply_location == "header":
            engine.set_default_header(cfg.apply_name, value)
        elif cfg.apply_location == "query":
            engine.set_default_query_param(cfg.apply_name, value)
        else:
            engine.set_default_cookie(cfg.apply_name, value, domain=cfg.cookie_domain)


def _content_type_for(body: str) -> str:
    try:
        json.loads(body)
    except ValueError:
        return "application/x-www-form-urlencoded"
    return "application/json"
