"""Attack-surface diff: the reachable surface (endpoints/inputs) of two scans.

Also guards the GitLab CI / Jenkins example configs against drifting from the CLI's
real flags and documented env-var names.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from cli.novascan_ci import build_parser as build_ci_parser
from reports import (
    SurfaceDiff,
    SurfaceEntry,
    compute_surface_diff,
    render_surface_diff_html,
    to_surface_diff_json,
)

# ---------------------------------------------------------------- surface diff
#
# Endpoints arrive as plain dicts (a scan's crawl result), so the function is pure.


def _ep(url, method="GET", inputs=None):
    ep = {"url_template": url, "method": method}
    if inputs is not None:
        ep["inputs"] = inputs
    return ep


def test_added_removed_unchanged() -> None:
    previous = [
        _ep("https://a/search", inputs=[{"name": "q", "location": "query"}]),
        _ep("https://a/login", inputs=[{"name": "user", "location": "body"}]),
    ]
    current = [
        _ep("https://a/search", inputs=[{"name": "q", "location": "query"}]),  # unchanged
        _ep("https://a/users/{id}", inputs=[{"name": "id", "location": "path"}]),  # added
    ]
    diff = compute_surface_diff(previous, current)

    assert [(e.url_template, e.param) for e in diff.unchanged] == [("https://a/search", "q")]
    assert [(e.url_template, e.param) for e in diff.added] == [("https://a/users/{id}", "id")]
    assert [(e.url_template, e.param) for e in diff.removed] == [("https://a/login", "user")]
    assert diff.summary() == {
        "added": 1, "removed": 1, "unchanged": 1, "total_previous": 2, "total_current": 2,
    }


def test_no_baseline_makes_everything_added() -> None:
    current = [_ep("https://a/1", inputs=[{"name": "x", "location": "query"}])]
    diff = compute_surface_diff([], current)
    assert len(diff.added) == 1 and diff.removed == [] and diff.unchanged == []
    assert compute_surface_diff(None, None) == SurfaceDiff()


def test_same_endpoint_different_param_is_add_plus_remove() -> None:
    # Adding a parameter to an existing route changes the *input* surface: the old
    # input point is gone, the new one appears; the route identity alone is not enough.
    previous = [_ep("https://a/x", inputs=[{"name": "a", "location": "query"}])]
    current = [_ep("https://a/x", inputs=[{"name": "b", "location": "query"}])]
    diff = compute_surface_diff(previous, current)
    assert [e.param for e in diff.added] == ["b"]
    assert [e.param for e in diff.removed] == ["a"]
    assert diff.unchanged == []


def test_endpoint_without_inputs_is_one_entry() -> None:
    diff = compute_surface_diff([], [_ep("https://a/health")])
    assert len(diff.added) == 1
    entry = diff.added[0]
    assert entry.param is None and entry.location is None and entry.is_endpoint_only
    assert entry.url_template == "https://a/health" and entry.method == "GET"


def test_method_matters_and_is_uppercased() -> None:
    previous = [{"url": "https://a/x", "method": "get"}]
    current = [{"url": "https://a/x", "method": "post"}]
    diff = compute_surface_diff(previous, current)
    assert {e.method for e in diff.added} == {"POST"}
    assert {e.method for e in diff.removed} == {"GET"}


def test_accepts_flat_single_input_and_bare_string_params() -> None:
    # Flat {"param": ...} shape and a plain-string params list both normalize.
    previous = [{"url": "https://a/x", "method": "GET", "param": "q", "location": "query"}]
    current = [{"url": "https://a/x", "method": "GET", "params": ["q"]}]
    diff = compute_surface_diff(previous, current)
    # Same route+param+method; location differs (query vs None) → not unchanged.
    assert diff.unchanged == []
    assert {(e.param, e.location) for e in diff.removed} == {("q", "query")}
    assert {(e.param, e.location) for e in diff.added} == {("q", None)}


def test_deduplicates_repeated_inputs() -> None:
    current = [
        _ep("https://a/x", inputs=[{"name": "q", "location": "query"}]),
        _ep("https://a/x", inputs=[{"name": "q", "location": "query"}]),
    ]
    diff = compute_surface_diff([], current)
    assert len(diff.added) == 1


def test_deterministic_ordering() -> None:
    current = [
        _ep("https://a/z", inputs=[{"name": "b", "location": "query"}]),
        _ep("https://a/a", inputs=[{"name": "a", "location": "query"}]),
    ]
    added = [(e.url_template, e.param) for e in compute_surface_diff([], current).added]
    assert added == sorted(added)


def test_ignores_malformed_entries() -> None:
    current = [None, {}, {"method": "GET"}, "not-a-dict",
               _ep("https://a/ok", inputs=[{"name": "q", "location": "query"}])]
    diff = compute_surface_diff([], current)
    assert [e.url_template for e in diff.added] == ["https://a/ok"]


# ---------------------------------------------------------------- JSON / HTML


def test_to_surface_diff_json_shape() -> None:
    diff = compute_surface_diff(
        [_ep("https://a/gone", inputs=[{"name": "g", "location": "query"}])],
        [_ep("https://a/new", inputs=[{"name": "n", "location": "body"}])],
    )
    doc = to_surface_diff_json(diff)
    assert doc["summary"]["added"] == 1 and doc["summary"]["removed"] == 1
    assert doc["added"] == [
        {"method": "GET", "url_template": "https://a/new", "param": "n", "location": "body"}
    ]
    assert doc["removed"][0]["url_template"] == "https://a/gone"


def test_render_surface_diff_html_escapes_and_lists() -> None:
    diff = compute_surface_diff(
        [],
        [_ep('https://a/<x>', inputs=[{"name": "<script>", "location": "query"}])],
    )
    html = render_surface_diff_html(diff)
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "&lt;x&gt;" in html
    assert "added" in html


def test_render_surface_diff_html_empty() -> None:
    html = render_surface_diff_html(compute_surface_diff([], []))
    assert "No surface discovered" in html


def test_surface_entry_key_identity() -> None:
    a = SurfaceEntry(method="GET", url_template="https://a/x", param="q", location="query")
    b = SurfaceEntry(method="GET", url_template="https://a/x", param="q", location="query")
    assert a.key == b.key


# ------------------------------------------------- CI example config drift guards

_ROOT = Path(__file__).resolve().parent.parent
_CI = _ROOT / "ci"
_GITLAB = _CI / "gitlab" / ".gitlab-ci.yml"
_JENKINS = _CI / "jenkins" / "Jenkinsfile"
# The CI templates now run the dependency-free client (novascan-ci.py) that the server
# hands out, not the dast-scan CLI. Every runnable --flag in a template must be one the
# client actually defines, or the pipeline dies on an unknown option at scan time.
_CI_TEMPLATES = (
    _CI / "github-action" / "action.yml",
    _GITLAB,
    _JENKINS,
    _CI / "azure-devops" / "azure-pipelines.yml",
    _CI / "bitbucket" / "bitbucket-pipelines.yml",
)

# Env vars every template must reference: without them the pipeline loses its server
# URL or its token. (The GitHub Action wires these through its own inputs, so it is
# checked separately below.)
_REQUIRED_ENV = ("NOVASCAN_SERVER", "NOVASCAN_TOKEN")


def _ci_client_option_strings() -> set[str]:
    opts: set[str] = set()
    for action in build_ci_parser()._actions:
        opts.update(action.option_strings)
    return opts


def _strip_comments(text: str) -> str:
    """Drop `#`/`//` comment lines so we test what the pipeline runs, not its docs."""
    out = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        out.append(line)
    return "\n".join(out)


@pytest.mark.parametrize("path", _CI_TEMPLATES, ids=lambda p: p.parent.name)
def test_ci_template_uses_only_flags_the_client_defines(path) -> None:  # type: ignore[no-untyped-def]
    text = path.read_text()
    # curl (the download step) legitimately uses its own flags; everything else must
    # be a flag the client defines.
    known = _ci_client_option_strings() | {"--cacert"}
    used = set(re.findall(r"(?<!\w)--[a-z][a-z0-9-]+", _strip_comments(text)))
    unknown = used - known
    assert not unknown, f"{path.parent.name} template uses flags the client lacks: {unknown}"
    assert "novascan-ci.py" in text, f"{path.parent.name} does not run the CI client"
    assert "--fail-on-new" in used, f"{path.parent.name} template has no severity gate"


def test_gitlab_config_is_valid_yaml_and_names_the_env() -> None:
    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(_GITLAB.read_text())
    assert isinstance(doc, dict) and "dast" in doc
    for env in _REQUIRED_ENV:
        assert env in _GITLAB.read_text(), f"{env} missing from GitLab config"


def test_jenkinsfile_parses_and_names_the_env() -> None:
    text = _JENKINS.read_text()
    assert "pipeline {" in text
    for section in ("agent", "environment", "stages", "steps"):
        assert section in text, f"Jenkinsfile missing '{section}'"
    assert text.count("{") == text.count("}"), "unbalanced braces in Jenkinsfile"
    assert "credentials('novascan-token')" in text  # token from Jenkins credentials
    for env in _REQUIRED_ENV:
        assert env in text, f"{env} missing from Jenkinsfile"


def test_no_ci_template_passes_the_token_as_a_flag() -> None:
    # The token must come from the environment / a secret, never a --token literal.
    for path in _CI_TEMPLATES:
        runnable = _strip_comments(path.read_text())
        assert "--token" not in runnable, f"{path.parent.name} passes --token (logs the secret)"
