"""Target ownership verification — token issuance, expected records, DNS/HTTP checks."""

from __future__ import annotations

import pytest

from scanner.scope import ownership
from scanner.scope.ownership import (
    TOKEN_PREFIX,
    VerificationResult,
    dns_record_name,
    expected_dns_record,
    expected_http_url,
    issue_token,
    normalise_host,
    verify,
)

HOST = "app.example.com"


# ------------------------------------------------------------- pure helpers
def test_issue_token_is_prefixed_random_and_host_validated() -> None:
    a, b = issue_token(HOST), issue_token(HOST)
    assert a.startswith(TOKEN_PREFIX) and b.startswith(TOKEN_PREFIX)
    assert a != b and len(a) > len(TOKEN_PREFIX) + 20
    with pytest.raises(ValueError):
        issue_token("")


def test_expected_locations() -> None:
    token = "novascan-verify=abc"
    assert dns_record_name(HOST) == "_novascan.app.example.com"
    assert expected_dns_record(HOST, token) == '_novascan.app.example.com TXT "novascan-verify=abc"'
    assert expected_http_url(HOST) == "https://app.example.com/.well-known/novascan-verify.txt"
    # URL / port / trailing-dot forms normalise to the bare host.
    assert expected_http_url("https://App.Example.com:8443/x") == expected_http_url(HOST)
    assert normalise_host("app.example.com.") == HOST
    assert normalise_host("app.example.com:443") == HOST
    assert normalise_host("   ") is None and normalise_host("bad host") is None


# ------------------------------------------------------------- DNS
def _resolver(table: dict[str, list[str]]):
    seen: list[str] = []

    async def resolve_txt(name: str) -> list[str]:
        seen.append(name)
        return table.get(name, [])

    resolve_txt.seen = seen  # type: ignore[attr-defined]
    return resolve_txt


async def test_dns_verifies_at_novascan_label() -> None:
    token = issue_token(HOST)
    resolve = _resolver({"_novascan.app.example.com": ["v=spf1 -all", token]})
    result = await verify(HOST, token, "dns", resolve_txt=resolve)
    assert result == VerificationResult(
        True, "dns", "TXT record found at _novascan.app.example.com"
    )
    assert resolve.seen == ["_novascan.app.example.com"]  # apex not consulted on success


async def test_dns_falls_back_to_apex_and_tolerates_quotes() -> None:
    token = issue_token(HOST)
    resolve = _resolver({"app.example.com": [f'"{token}"']})
    result = await verify(HOST, token, "dns", resolve_txt=resolve)
    assert result.ok and result.method == "dns" and "app.example.com" in result.detail
    assert resolve.seen == ["_novascan.app.example.com", "app.example.com"]


async def test_dns_mismatch_and_absence_are_reported() -> None:
    token = issue_token(HOST)
    other = issue_token(HOST)
    mismatch = await verify(HOST, token, "dns", resolve_txt=_resolver({HOST: [other]}))
    assert not mismatch.ok and "none match" in mismatch.detail
    absent = await verify(HOST, token, "dns", resolve_txt=_resolver({}))
    assert not absent.ok and "no TXT records" in absent.detail


async def test_dns_resolver_exception_never_raises() -> None:
    async def boom(name: str) -> list[str]:
        raise RuntimeError("resolver exploded")

    result = await verify(HOST, issue_token(HOST), "dns", resolve_txt=boom)
    assert not result.ok and "RuntimeError" in result.detail


# ------------------------------------------------------------- HTTP
def _fetcher(status: int, body: str):
    urls: list[str] = []

    async def fetch(url: str) -> tuple[int, str]:
        urls.append(url)
        return status, body

    fetch.urls = urls  # type: ignore[attr-defined]
    return fetch


async def test_http_verifies_well_known_file() -> None:
    token = issue_token(HOST)
    fetch = _fetcher(200, f"﻿# NovaScan\n  {token}  \n")
    result = await verify(HOST, token, "http", fetch=fetch)
    assert result.ok and result.method == "http"
    assert fetch.urls == ["https://app.example.com/.well-known/novascan-verify.txt"]


async def test_http_wrong_status_or_content_fails() -> None:
    token = issue_token(HOST)
    missing = await verify(HOST, token, "http", fetch=_fetcher(404, "not found"))
    assert not missing.ok and "HTTP 404" in missing.detail
    wrong = await verify(HOST, token, "http", fetch=_fetcher(200, "novascan-verify=other"))
    assert not wrong.ok and "does not contain the token" in wrong.detail


async def test_http_substring_does_not_match() -> None:
    token = issue_token(HOST)
    # Token embedded in a longer line is not a line-exact match.
    result = await verify(HOST, token, "http", fetch=_fetcher(200, f"prefix{token}suffix"))
    assert not result.ok


async def test_http_refuses_egress_banned_hosts() -> None:
    # The cloud metadata endpoint is refused by the egress policy in every mode
    # (loopback / RFC 1918 only in strict mode), so the fetcher is never called.
    fetch = _fetcher(200, "anything")
    host = "169.254.169.254"
    result = await verify(host, issue_token(host), "http", fetch=fetch)
    assert not result.ok and "refusing to fetch" in result.detail
    assert "cloud_metadata_endpoint" in result.detail
    assert fetch.urls == []  # never contacted


async def test_http_fetch_exception_never_raises() -> None:
    async def boom(url: str) -> tuple[int, str]:
        raise TimeoutError("slow")

    result = await verify(HOST, issue_token(HOST), "http", fetch=boom)
    assert not result.ok and "TimeoutError" in result.detail


# ------------------------------------------------------------- input validation
async def test_bad_method_host_or_token() -> None:
    token = issue_token(HOST)
    assert not (await verify(HOST, token, "carrier-pigeon")).ok
    assert "invalid host" in (await verify("", token, "dns", resolve_txt=_resolver({}))).detail
    assert "malformed token" in (await verify(HOST, "abc", "dns", resolve_txt=_resolver({}))).detail
    assert "malformed token" in (await verify(HOST, TOKEN_PREFIX, "dns")).detail


async def test_default_resolver_without_dnspython_returns_empty(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):  # type: ignore[no-untyped-def]
        if name.startswith("dns"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    assert await ownership._default_resolve_txt("_novascan.app.example.com") == []
