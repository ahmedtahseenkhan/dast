"""The check catalog lists every test a scan can run, with what each can report.

Scan policies select from it and compliance coverage reads its CWEs, so a check that
is missing, or that emits a CWE it does not declare, would silently fall out of the
policies that should run it ("PCI DSS" leaving out the one check that finds a PCI
weakness). These tests read the engine and the source so neither can drift.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from detection.catalog import (
    _STATIC_NEEDS,
    NEEDS_API_DEFINITION,
    NEEDS_DESTRUCTIVE,
    NEEDS_OAST,
    POST_SCAN,
    POST_SCAN_ENTRIES,
    catalog,
    catalog_ids,
    cwes_for,
)
from detection.orchestrator import build_default_engine
from reports.comparability import POST_PASS_CHECKS
from scanner.importers.model import Operation

_ROOT = Path(__file__).resolve().parent.parent
_CWE = re.compile(r'"(CWE-\d+)"')


def _engine_ids(**kwargs) -> set[str]:  # type: ignore[no-untyped-def]
    engine = build_default_engine(**kwargs)
    return {c.check_id for group in (engine.passive_checks, engine.site_checks,
                                     engine.flow_checks, engine.active_checks)
            for c in group}


def test_every_check_any_engine_build_can_run_is_in_the_catalog() -> None:
    stub = object()
    op = Operation(method="GET", path="/")
    ids = catalog_ids()
    for site_type in ("web", "api"):
        for kwargs in (
            {},
            {"allow_destructive": True},
            {"oast": stub},
            {"api_operations": [op], "anonymous_prober": stub, "graphql_schema": {"types": {}}},
            {"profile": "light"},
        ):
            missing = _engine_ids(site_type=site_type, **kwargs) - ids
            assert not missing, f"{site_type} {kwargs}: not in the catalog: {missing}"


def test_prerequisites_are_read_off_the_engine() -> None:
    cat = catalog()
    assert NEEDS_DESTRUCTIVE in cat["default-credentials"].needs
    assert NEEDS_DESTRUCTIVE in cat["user-enumeration"].needs
    assert NEEDS_OAST in cat["ssrf"].needs
    assert NEEDS_API_DEFINITION in cat["api-auth-not-enforced"].needs
    assert cat["sql-injection"].needs == ()
    assert cat["api-server-error"].site_types == ("api",)
    assert cat["dom-xss"].site_types == ("web",)
    for check_id in _STATIC_NEEDS:
        assert check_id in cat, f"declared prerequisite for unknown check {check_id}"


def _check_classes() -> list[tuple[Path, ast.ClassDef, dict[str, object]]]:
    out = []
    for path in sorted((_ROOT / "detection" / "checks").glob("*.py")):
        tree = ast.parse(path.read_text())
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            attrs: dict[str, object] = {}
            for stmt in node.body:
                if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                        and isinstance(stmt.targets[0], ast.Name)):
                    try:
                        attrs[stmt.targets[0].id] = ast.literal_eval(stmt.value)
                    except ValueError:
                        continue
            if isinstance(attrs.get("check_id"), str):
                out.append((path, node, attrs))
    return out


def test_every_cwe_a_check_can_emit_is_declared() -> None:
    """A CWE literal in a check class, or in a module whose only check it is, must be
    its ``cwe`` or in its ``also_cwes``."""
    classes = _check_classes()
    per_module: dict[Path, int] = {}
    for path, _, _ in classes:
        per_module[path] = per_module.get(path, 0) + 1
    problems = []
    for path, node, attrs in classes:
        source = path.read_text()
        literals = set(_CWE.findall(ast.get_source_segment(source, node) or ""))
        if per_module[path] == 1:
            tree = ast.parse(source)
            for stmt in tree.body:
                if not isinstance(stmt, ast.ClassDef):
                    literals |= set(_CWE.findall(ast.get_source_segment(source, stmt) or ""))
        declared = {attrs.get("cwe"), *attrs.get("also_cwes", ())}
        undeclared = literals - declared
        if undeclared:
            problems.append(f"{path.name}:{attrs['check_id']} emits {sorted(undeclared)}")
    assert not problems, "add them to the check's also_cwes: " + "; ".join(problems)


def test_module_level_cwes_in_shared_modules_have_an_owner() -> None:
    """A module with several checks may not keep CWE literals outside its classes, nor
    may a helper module: there would be no telling which check emits them."""
    classes = _check_classes()
    counts: dict[Path, int] = {}
    for path, _, _ in classes:
        counts[path] = counts.get(path, 0) + 1
    for path in sorted((_ROOT / "detection" / "checks").glob("*.py")):
        if counts.get(path, 0) == 1:
            continue
        tree = ast.parse(source := path.read_text())
        loose = {c for stmt in tree.body if not isinstance(stmt, ast.ClassDef)
                 for c in _CWE.findall(ast.get_source_segment(source, stmt) or "")}
        assert not loose, f"{path.name} has CWE literals outside any check: {loose}"


def _runner_findings() -> list[tuple[str, str]]:
    """(check id, cwe) of every Finding the scan runner builds in api/state.py. An
    f-string id (``f"email-{w.kind}"``) is returned as its prefix plus ``*``."""
    tree = ast.parse((_ROOT / "api" / "state.py").read_text())
    out = []
    for call in ast.walk(tree):
        if not (isinstance(call, ast.Call) and getattr(call.func, "id", "") == "Finding"):
            continue
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        cid, cwe = kw.get("check_id"), kw.get("cwe")
        if isinstance(cid, ast.Constant):
            ident = str(cid.value)
        elif isinstance(cid, ast.JoinedStr) and isinstance(cid.values[0], ast.Constant):
            ident = str(cid.values[0].value) + "*"
        else:
            continue
        out.append((ident, cwe.value if isinstance(cwe, ast.Constant) else ""))
    return out


#: Findings the runner builds that no policy selects: a coverage note, always on.
_NOT_A_CHECK = {"auth-coverage-differential"}


def test_every_finding_the_scan_runner_builds_belongs_to_a_post_scan_entry() -> None:
    found = _runner_findings()
    assert found, "the AST walk found no findings in api/state.py"
    for ident, cwe in found:
        if ident in _NOT_A_CHECK:
            continue
        if ident.endswith("*"):
            owners = [e for e in POST_SCAN_ENTRIES
                      if any(i.startswith(ident[:-1]) for i in e.emits)]
        else:
            owners = [e for e in POST_SCAN_ENTRIES if ident in e.emits]
        assert owners, f"{ident} is built by the scan runner but no post-scan entry emits it"
        assert cwe in owners[0].cwes, f"{ident} carries {cwe}, not declared by {owners[0].id}"


def test_every_post_scan_entry_names_a_step_the_runner_has() -> None:
    source = (_ROOT / "api" / "state.py").read_text()
    for entry in POST_SCAN_ENTRIES:
        assert entry.stages == (POST_SCAN,)
        assert f'"{entry.step}"' in source, f"no _post_pass step named {entry.step!r}"
    # The diff's table of what each step reports is read from the same entries.
    for entry in POST_SCAN_ENTRIES:
        assert POST_PASS_CHECKS[entry.step] == entry.emits


def test_cwes_for_reads_every_declared_cwe() -> None:
    assert cwes_for(["security-headers"]) == {"CWE-693", "CWE-1004", "CWE-1275", "CWE-614"}
    assert cwes_for(["tls-configuration", "nope"]) == {"CWE-327", "CWE-295"}
    assert cwes_for([]) == frozenset()


def test_catalog_ids_fit_the_policy_id_rules() -> None:
    # Ids travel in custom policies' JSON and in the policy editor's URLs.
    for check_id in catalog_ids():
        assert re.fullmatch(r"[a-z0-9][a-z0-9-]*", check_id), check_id


def _ids_in(source: str) -> set[str]:
    from tests import _emitted as E

    found = set(E._ID.findall(source)) | set(E._EMIT.findall(source))
    try:
        found |= E._positional_ids(ast.parse(source))
    except SyntaxError:  # a class body on its own is not always a module
        pass
    return found


def test_every_finding_id_a_check_can_emit_is_declared() -> None:
    """A retest picks the check to re-run, and a diff asks whether it ran, by the
    finding's id: an id the check does not declare would be "not re-tested" forever."""
    from tests import _emitted as E

    classes = _check_classes()
    per_module: dict[Path, int] = {}
    for path, _, _ in classes:
        per_module[path] = per_module.get(path, 0) + 1
    problems = []
    for path, node, attrs in classes:
        source = path.read_text()
        ids = _ids_in(ast.get_source_segment(source, node) or "")
        if per_module[path] == 1:
            ids |= _ids_in(source)
            ids |= {i for i in E._TEMPLATED_IDS if i.startswith(str(attrs["check_id"]))}
        declared = {attrs["check_id"], *attrs.get("also_emits", ())}
        undeclared = ids - declared
        if undeclared:
            problems.append(f"{path.name}:{attrs['check_id']} emits {sorted(undeclared)}")
    assert not problems, "add them to the check's also_emits: " + "; ".join(problems)


def test_every_emitted_id_maps_back_to_one_entry() -> None:
    from detection.catalog import entry_for_finding
    from tests._emitted import emitted_ids

    unmapped = sorted(i for i in emitted_ids()
                      if entry_for_finding(i) is None and i not in _NOT_A_CHECK
                      and i not in {"exposed-service", "network-vulnerable-service"})
    assert not unmapped, f"finding ids no catalog entry reports: {unmapped}"
    assert entry_for_finding("insecure-cookie").id == "security-headers"
    assert entry_for_finding("email-dmarc-weak").id == "email-security"
    assert entry_for_finding("tls-untrusted-certificate").id == "tls-configuration"
