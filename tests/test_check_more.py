"""Path traversal, command injection, SSTI, and open redirect checks.

Each has a positive case and a safe case (the false-positive corpus).
"""

from __future__ import annotations

import re
from urllib.parse import unquote

import httpx
import respx

from detection.checks import (
    CommandInjectionCheck,
    OpenRedirectCheck,
    PathTraversalCheck,
    SstiCheck,
)
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeManager

HTML = {"content-type": "text/html"}


def _val(request: httpx.Request) -> str:
    items = list(request.url.params.multi_items())
    return items[-1][1] if items else ""


def _inp(path: str, name: str, example: str = "x") -> InjectableInput:
    return InjectableInput(
        url=f"https://app.example.com{path}",
        method="GET",
        location=InputLocation.QUERY,
        name=name,
        example_value=example,
    )


async def _run(manager: ScopeManager, check, inp, handler):  # type: ignore[no-untyped-def]
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.route(host="app.example.com").mock(side_effect=handler)
    async with GuardedHttpEngine(manager) as engine:
        return await check.run(inp, Executor(engine))


# ------------------------------------------------------------- path traversal
def _trav_vuln(request: httpx.Request) -> httpx.Response:
    if "passwd" in unquote(_val(request)).lower():
        return httpx.Response(200, text="root:x:0:0:root:/root:/bin/bash", headers=HTML)
    return httpx.Response(200, text=f"contents of {_val(request)}", headers=HTML)


def _trav_safe(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="contents of a safe sanitized file", headers=HTML)


@respx.mock
async def test_path_traversal_detected(manager: ScopeManager) -> None:
    inp = _inp("/download", "file", "index")
    findings = await _run(manager, PathTraversalCheck(), inp, _trav_vuln)
    assert len(findings) == 1 and findings[0].cwe == "CWE-22"


@respx.mock
async def test_path_traversal_safe_no_finding(manager: ScopeManager) -> None:
    inp = _inp("/download", "file", "index")
    findings = await _run(manager, PathTraversalCheck(), inp, _trav_safe)
    assert findings == []


# ------------------------------------------------------------ command injection
def _expand(m: re.Match[str]) -> str:
    return str(int(m.group(1)) * int(m.group(2)))


def _shell(request: httpx.Request) -> httpx.Response:
    s = re.sub(r"\$\(\((\d+)\*(\d+)\)\)", _expand, _val(request))
    m = re.search(r"(?:;|\||&&|&|\n)\s*echo\s+(\S+)", s)
    return httpx.Response(200, text=f"PING host\n{m.group(1) if m else ''}", headers=HTML)


def _shell_safe(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="PING host: 64 bytes from host", headers=HTML)


@respx.mock
async def test_command_injection_detected(manager: ScopeManager) -> None:
    inp = _inp("/ping", "host", "localhost")
    findings = await _run(manager, CommandInjectionCheck(), inp, _shell)
    assert len(findings) == 1 and findings[0].cwe == "CWE-78"
    assert findings[0].severity == "critical"


@respx.mock
async def test_command_injection_reflection_only_no_finding(manager: ScopeManager) -> None:
    # Reflects input verbatim (no shell) → the arithmetic is NOT evaluated → no finding.
    def reflect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=f"PING {_val(request)}", headers=HTML)

    findings = await _run(manager, CommandInjectionCheck(), _inp("/ping", "host"), reflect)
    assert findings == []


@respx.mock
async def test_command_injection_safe_no_finding(manager: ScopeManager) -> None:
    findings = await _run(manager, CommandInjectionCheck(), _inp("/ping", "host"), _shell_safe)
    assert findings == []


# --------------------------------------------------------------------- SSTI
def _ssti_vuln(request: httpx.Request) -> httpx.Response:
    rendered = re.sub(
        r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}",
        lambda m: str(int(m.group(1)) * int(m.group(2))),
        _val(request),
    )
    return httpx.Response(200, text=f"Hello {rendered}", headers=HTML)


def _ssti_safe(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text=f"Hello {_val(request)}", headers=HTML)  # literal echo


@respx.mock
async def test_ssti_detected(manager: ScopeManager) -> None:
    findings = await _run(manager, SstiCheck(), _inp("/render", "name", "Guest"), _ssti_vuln)
    assert len(findings) == 1 and findings[0].cwe == "CWE-1336"


@respx.mock
async def test_ssti_reflection_only_no_finding(manager: ScopeManager) -> None:
    findings = await _run(manager, SstiCheck(), _inp("/render", "name", "Guest"), _ssti_safe)
    assert findings == []


# ---------------------------------------------------------------- open redirect
def _redir_vuln(request: httpx.Request) -> httpx.Response:
    return httpx.Response(302, headers={"location": _val(request)})


def _redir_safe(request: httpx.Request) -> httpx.Response:
    return httpx.Response(302, headers={"location": "/dashboard"})  # same-origin only


@respx.mock
async def test_open_redirect_detected(manager: ScopeManager) -> None:
    findings = await _run(manager, OpenRedirectCheck(), _inp("/go", "url", "/home"), _redir_vuln)
    assert len(findings) == 1 and findings[0].cwe == "CWE-601"


@respx.mock
async def test_open_redirect_same_origin_no_finding(manager: ScopeManager) -> None:
    findings = await _run(manager, OpenRedirectCheck(), _inp("/go", "url", "/home"), _redir_safe)
    assert findings == []
