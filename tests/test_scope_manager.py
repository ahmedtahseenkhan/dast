"""Scope manager + authorization gate: the safety guarantees of Phase 1."""

from __future__ import annotations

import pytest

from scanner.scope import (
    Authorization,  # noqa: F401  (re-exported surface check)
    MalformedTargetError,
    OutOfScopeError,
    ScopeConfig,
    ScopeManager,
    ScopeRule,
    UnauthorizedTargetError,
)


# --------------------------------------------------------------- pure evaluate
class TestScopeEvaluation:
    def test_in_scope_url_allowed(self, manager: ScopeManager) -> None:
        assert manager.evaluate("https://app.example.com/search").allowed

    def test_subdomain_wildcard_allowed(self, manager: ScopeManager) -> None:
        assert manager.evaluate("https://api.example.com/v1").allowed
        assert manager.evaluate("https://a.b.example.com/").allowed

    def test_unrelated_host_blocked(self, manager: ScopeManager) -> None:
        d = manager.evaluate("https://evil.com/")
        assert not d.allowed
        assert d.reason == "no_matching_host_rule"

    def test_lookalike_host_not_matched_by_wildcard(self, manager: ScopeManager) -> None:
        # "*.example.com" must not match "notexample.com" or "example.com.evil.com"
        assert not manager.evaluate("https://notexample.com/").allowed
        assert not manager.evaluate("https://example.com.evil.com/").allowed

    def test_wrong_scheme_blocked(self, manager: ScopeManager) -> None:
        d = manager.evaluate("http://app.example.com/")  # rule is https-only
        assert not d.allowed
        assert d.reason in {"port_not_allowed", "no_matching_host_rule"}

    def test_wrong_port_blocked(self, manager: ScopeManager) -> None:
        d = manager.evaluate("http://localhost:8080/")  # only :3000 allowed
        assert not d.allowed
        assert d.reason == "port_not_allowed"

    def test_correct_port_allowed(self, manager: ScopeManager) -> None:
        assert manager.evaluate("http://localhost:3000/rest/products").allowed

    def test_excluded_path_blocked(self, manager: ScopeManager) -> None:
        d = manager.evaluate("https://app.example.com/logout")
        assert not d.allowed
        assert d.reason == "path_excluded"

    def test_non_http_scheme_is_malformed(self, manager: ScopeManager) -> None:
        for url in ("file:///etc/passwd", "ftp://app.example.com/", "javascript:alert(1)"):
            d = manager.evaluate(url)
            assert not d.allowed

    def test_include_paths_restrict_surface(self) -> None:
        cfg = ScopeConfig(
            rules=(
                ScopeRule(
                    host="api.example.com",
                    schemes=frozenset({"https"}),
                    include_paths=(r"^/v1/",),
                ),
            )
        )
        mgr = ScopeManager(cfg)
        assert mgr.evaluate("https://api.example.com/v1/users").allowed
        assert not mgr.evaluate("https://api.example.com/internal").allowed


# --------------------------------------------------------------------- guard()
class TestGuardAndAuthorization:
    def test_guard_blocks_out_of_scope_and_audits(self, manager: ScopeManager) -> None:
        with pytest.raises(OutOfScopeError):
            manager.guard("https://evil.com/")
        blocked = manager.audit.find("request.blocked")
        assert len(blocked) == 1
        assert blocked[0].detail["reason"] == "no_matching_host_rule"
        assert blocked[0].target == "evil.com"

    def test_guard_blocks_in_scope_but_unauthorized_target(self, manager: ScopeManager) -> None:
        # URL is in scope, but no authorization exists yet.
        with pytest.raises(UnauthorizedTargetError):
            manager.guard("https://app.example.com/search")
        blocked = manager.audit.find("request.blocked")
        assert blocked[-1].detail["reason"] == "target_not_authorized"

    def test_guard_allows_in_scope_authorized_target_and_audits(
        self, manager: ScopeManager
    ) -> None:
        manager.authorize("app.example.com", authorized_by="tester@corp")
        decision = manager.guard("https://app.example.com/search?q=1")
        assert decision.allowed
        assert manager.audit.find("authorization.granted")
        assert manager.audit.find("request.allowed")

    def test_authorization_is_host_scoped_not_global(self, manager: ScopeManager) -> None:
        manager.authorize("app.example.com", authorized_by="tester@corp")
        # Different in-scope host (wildcard) is still unauthorized on its own.
        with pytest.raises(UnauthorizedTargetError):
            manager.guard("https://api.example.com/v1")

    def test_malformed_url_raises_malformed(self, manager: ScopeManager) -> None:
        manager.authorize("app.example.com", authorized_by="tester@corp")
        with pytest.raises(MalformedTargetError):
            manager.guard("file:///etc/passwd")


# ----------------------------------------------------------------- config edge
class TestConfigValidation:
    def test_bad_scheme_in_rule_rejected(self) -> None:
        with pytest.raises(ValueError):
            ScopeRule(host="x.example.com", schemes=frozenset({"gopher"}))

    def test_bad_regex_in_rule_rejected_at_config_time(self) -> None:
        import re

        with pytest.raises(re.error):
            ScopeRule(host="x.example.com", exclude_paths=(r"([",))
