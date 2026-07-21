"""localhost -> host-gateway rewrite so a containerized scanner reaches the host."""

from __future__ import annotations

from api.main import _apply_gateway


def test_localhost_rewritten_to_gateway(monkeypatch) -> None:
    monkeypatch.setenv("DAST_HOST_GATEWAY", "host.docker.internal")
    assert _apply_gateway("http://localhost:3000/") == "http://host.docker.internal:3000/"
    assert _apply_gateway("http://127.0.0.1:4280/login.php") == \
        "http://host.docker.internal:4280/login.php"
    assert _apply_gateway("https://localhost/") == "https://host.docker.internal/"


def test_non_local_host_untouched(monkeypatch) -> None:
    monkeypatch.setenv("DAST_HOST_GATEWAY", "host.docker.internal")
    assert _apply_gateway("https://example.com/") == "https://example.com/"
    assert _apply_gateway("http://juice-shop:3000/") == "http://juice-shop:3000/"


def test_no_gateway_is_noop(monkeypatch) -> None:
    monkeypatch.delenv("DAST_HOST_GATEWAY", raising=False)
    assert _apply_gateway("http://localhost:3000/") == "http://localhost:3000/"
