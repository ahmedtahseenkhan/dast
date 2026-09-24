"""The CI gate: which findings break a build, and when poor coverage should.

``--fail-on high`` is a blunt instrument. A team adopting a scanner needs somewhere
to put the classes it has not triaged yet — otherwise the only usable setting is
"off" — and somewhere to say "we do not care about anything under /docs". A policy
file is that, and it has to be readable by a client that runs on a bare build agent
with nothing installed.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "novascan_ci_policy", Path(__file__).resolve().parents[1] / "cli" / "novascan_ci.py"
)
ci = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(ci)


def _write(tmp_path: Path, policy: dict) -> str:
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(policy))
    return str(path)


def _finding(check_id: str, url: str = "https://api.example.com/users") -> dict:
    return {"check_id": check_id, "title": check_id, "target_url": url}


# --------------------------------------------------------------- loading

def test_the_shipped_example_is_a_valid_policy(tmp_path: Path) -> None:
    """``--policy-example`` is what people start from. If it does not load, the first
    thing anyone tries fails."""
    path = tmp_path / "example.json"
    path.write_text(ci.POLICY_EXAMPLE)
    policy = ci._load_policy(str(path))
    assert policy["default"] == "warn"
    assert policy["checks"]["sql-injection"] == "fail"
    assert policy["min_api_coverage"] == 80


@pytest.mark.parametrize(
    ("policy", "message"),
    [
        ({"default": "explode"}, "default must be one of"),
        ({"checks": ["sql-injection"]}, "must be an object"),
        ({"checks": {"sqli": "maybe"}}, "must be one of"),
        ({"ignore_paths": "/health"}, "must be a list"),
        ({"min_api_coverage": "most"}, "must be a number"),
    ],
)
def test_a_broken_policy_is_refused_with_a_usable_message(
    tmp_path: Path, policy: dict, message: str
) -> None:
    """A policy that silently does nothing is worse than no policy: the build goes
    green and nobody learns why."""
    with pytest.raises(ci.CiError, match=message):
        ci._load_policy(_write(tmp_path, policy))


def test_malformed_json_names_the_file(tmp_path: Path) -> None:
    path = tmp_path / "policy.json"
    path.write_text("{not json")
    with pytest.raises(ci.CiError, match="is not valid JSON"):
        ci._load_policy(str(path))


# ------------------------------------------------------------- applying

def test_each_action_does_what_it_says(tmp_path: Path) -> None:
    policy = ci._load_policy(_write(tmp_path, {
        "default": "warn",
        "checks": {"sql-injection": "fail", "missing-sri": "ignore"},
    }))
    failing, warning, ignored = ci.apply_policy(
        [_finding("sql-injection"), _finding("missing-sri"), _finding("security-headers")],
        policy,
    )
    assert [f["check_id"] for f in failing] == ["sql-injection"]
    assert [f["check_id"] for f in warning] == ["security-headers"]
    assert [f["check_id"] for f in ignored] == ["missing-sri"]


def test_a_path_glob_beats_the_checks_own_action(tmp_path: Path) -> None:
    """"We do not care about anything under /docs" is a statement about the endpoint.
    A team that has excluded a path should not also have to list every check that
    might fire there."""
    policy = ci._load_policy(_write(tmp_path, {
        "default": "fail",
        "checks": {"sql-injection": "fail"},
        "ignore_paths": ["/docs/*", "/health"],
    }))
    failing, _, ignored = ci.apply_policy([
        _finding("sql-injection", "https://api.example.com/docs/swagger"),
        _finding("sql-injection", "https://api.example.com/health"),
        _finding("sql-injection", "https://api.example.com/users"),
    ], policy)
    assert len(ignored) == 2
    assert [f["target_url"] for f in failing] == ["https://api.example.com/users"]


def test_an_unlisted_check_takes_the_default(tmp_path: Path) -> None:
    strict = ci._load_policy(_write(tmp_path, {"default": "fail"}))
    failing, _, _ = ci.apply_policy([_finding("anything-at-all")], strict)
    assert len(failing) == 1

    lenient = ci._load_policy(_write(tmp_path, {"default": "ignore"}))
    failing, _, ignored = ci.apply_policy([_finding("anything-at-all")], lenient)
    assert not failing and len(ignored) == 1


# ------------------------------------------------------------- coverage

def test_poor_api_coverage_can_fail_the_build() -> None:
    """The gate that makes the others mean something: a scan that reached 3 of 10
    endpoints reports nothing about the other 7, and "nothing" is what a green build
    looks like."""
    scan = {"result": {"api_coverage": {"tested": 3, "total": 10}}}
    message = ci.coverage_shortfall(scan, 80)
    assert message is not None
    assert "30%" in message and "3/10" in message
    assert "never reached" in message


def test_good_coverage_passes() -> None:
    scan = {"result": {"api_coverage": {"tested": 9, "total": 10}}}
    assert ci.coverage_shortfall(scan, 80) is None


def test_a_web_scan_is_not_judged_on_api_coverage() -> None:
    """There are no declared endpoints to have missed, so the gate must not fire —
    otherwise a policy shared across repos breaks every non-API build."""
    assert ci.coverage_shortfall({"result": {}}, 80) is None
    assert ci.coverage_shortfall({"result": {"api_coverage": {"total": 0}}}, 80) is None


def test_no_minimum_means_no_coverage_gate() -> None:
    scan = {"result": {"api_coverage": {"tested": 1, "total": 100}}}
    assert ci.coverage_shortfall(scan, None) is None


# ---------------------------------------------------------- scan options

def test_endpoint_filters_are_parsed_into_the_selection() -> None:
    assert ci._endpoint_filter(["GET /users/{id}", "post /orders"]) == [
        {"method": "GET", "path": "/users/{id}"},
        {"method": "POST", "path": "/orders"},
    ]


def test_a_malformed_endpoint_filter_is_refused() -> None:
    with pytest.raises(ci.CiError, match="must be 'METHOD /path'"):
        ci._endpoint_filter(["/users"])


def test_a_definition_url_and_a_file_are_mutually_exclusive() -> None:
    parser = ci.build_parser()
    opts = parser.parse_args([
        "--target-url", "https://api.example.com", "--authorized-by", "ci",
        "--api-definition", "spec.json", "--api-definition-url", "https://x/spec.json",
    ])
    with pytest.raises(ci.CiError, match="either --api-definition or --api-definition-url"):
        ci.build_request(opts)


def test_the_new_scan_options_reach_the_request_body() -> None:
    parser = ci.build_parser()
    opts = parser.parse_args([
        "--target-url", "https://api.example.com", "--authorized-by", "ci",
        "--site-type", "api", "--api-definition-url", "https://api.example.com/openapi.json",
        "--endpoint-filter", "GET /users",
    ])
    _, body = ci.build_request(opts)
    assert body["site_type"] == "api"
    assert body["api_definition"]["source_url"] == "https://api.example.com/openapi.json"
    assert body["endpoint_filter"] == [{"method": "GET", "path": "/users"}]
