"""Phase-0 Light/Deep scan profiles.

Light is a fast, non-intrusive recon/config/passive subset; deep is the full catalog.
The guardrail here is that the light allowlist references only real check_ids and that
light genuinely excludes the intrusive tiers — otherwise "run the light scan" would
quietly run injection sweeps.
"""

from __future__ import annotations

from detection.orchestrator import _LIGHT_CHECK_IDS, build_default_engine


class _StubOast:
    def new_probe(self):  # type: ignore[no-untyped-def]
        return "t", "http://oast/t"

    def poll(self, token):  # type: ignore[no-untyped-def]
        return []


def _ids(engine) -> set[str]:  # type: ignore[no-untyped-def]
    return {
        c.check_id
        for c in [
            *engine.active_checks, *engine.passive_checks,
            *engine.site_checks, *engine.flow_checks,
        ]
    }


def test_light_is_a_strict_subset_of_deep() -> None:
    deep = _ids(build_default_engine(oast=_StubOast(), allow_destructive=True, profile="deep"))
    light = _ids(build_default_engine(oast=_StubOast(), allow_destructive=True, profile="light"))
    assert light < deep  # strictly smaller
    assert light  # but not empty


def test_light_allowlist_references_only_real_checks() -> None:
    """Every id in the allowlist must be a check the engine can actually build —
    a typo would silently drop a check from the light profile.

    The catalog spans both site types: a handful of checks exist only for API scans
    (``_API_ONLY_CHECK_IDS``), and a cheap one of those still belongs in the light
    allowlist. So the reference set is the union, not the web catalog alone —
    otherwise this rejects a real check for being on the other axis.
    """
    deep = _ids(build_default_engine(oast=_StubOast(), allow_destructive=True, profile="deep"))
    deep_api = _ids(build_default_engine(
        oast=_StubOast(), allow_destructive=True, profile="deep", site_type="api"))
    unknown = _LIGHT_CHECK_IDS - (deep | deep_api)
    assert not unknown, f"light allowlist references non-existent checks: {unknown}"


def test_light_excludes_the_intrusive_tiers() -> None:
    light = _ids(build_default_engine(oast=_StubOast(), allow_destructive=True, profile="light"))
    # No active injection sweep, no destructive, no browser/multi-identity flow.
    for intrusive in (
        "sql-injection", "reflected-xss", "command-injection", "malformed-input-handling",
        "default-credentials", "registration-weaknesses", "idor-bola",
        "vertical-privilege-escalation", "dom-xss", "ssrf",
    ):
        assert intrusive not in light, f"{intrusive} must not run in the light profile"


def test_light_includes_recon_and_passive() -> None:
    light = _ids(build_default_engine(profile="light"))
    for expected in ("security-headers", "server-config", "cors-misconfiguration",
                     "dangerous-http-methods", "known-vulnerable-component"):
        assert expected in light


def test_deep_is_the_default() -> None:
    default = _ids(build_default_engine(oast=_StubOast(), allow_destructive=True))
    deep = _ids(build_default_engine(oast=_StubOast(), allow_destructive=True, profile="deep"))
    assert default == deep
