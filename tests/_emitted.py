"""What the scanner can put on a finding, read from the source.

Mapping tables (compliance controls, STRIDE, executive categories) are only right if
they cover every CWE and finding id the code can emit. Hard-coding that set in a test
lets it drift exactly as the tables did: CWE-284 and CWE-269 were emitted by the
access-control checks and mapped to no control, so compliance printed "A01 Broken
Access Control: No issues observed" beside an authorization bypass. These functions
read the literals instead, so a new check or CWE that is not mapped fails a test.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
#: Where web findings are built: the checks, recon, the scanner's own probes, and the
#: scan assembly in api/state.py. The mobile analyser is left out: its findings are
#: reported against MASVS, not the web tables these tests guard.
_SOURCES = ("detection", "recon", "scanner")
#: Any quoted CWE: checks pass it as cwe="…", positionally to a local helper (the CSP
#: check's emit()), or from a lookup table (security-headers' cookie CWEs).
_CWE = re.compile(r'"(CWE-\d+)"')
_ID = re.compile(r'\bcheck_id\s*=\s*"([a-z0-9-]+)"')
#: The CSP check passes its finding ids to a local emit().
_EMIT = re.compile(r'\bemit\(\s*"([a-z0-9-]+)"')
#: Ids built from a template rather than written out.
_TEMPLATED_IDS = frozenset({
    "missing-sri-script", "missing-sri-stylesheet",
    "email-spf-missing", "email-spf-weak", "email-dmarc-missing", "email-dmarc-weak",
})


def _files() -> list[Path]:
    files = [p for d in _SOURCES for p in (_ROOT / d).rglob("*.py")]
    return [*files, _ROOT / "api" / "state.py"]


def emitted_cwes() -> set[str]:
    cwes: set[str] = set()
    for p in _files():
        cwes |= set(_CWE.findall(p.read_text()))
    return cwes


def _id_slots(tree: ast.AST) -> dict[str, int]:
    """Helpers in this file that take ``check_id`` positionally, and at which index."""
    slots: dict[str, int] = {}
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
            names = [a.arg for a in fn.args.args if a.arg not in ("self", "cls")]
            if "check_id" in names:
                slots[fn.name] = names.index("check_id")
    return slots


def _positional_id(call: ast.Call, slots: dict[str, int]) -> str | None:
    func = call.func
    slot = slots.get(func.id if isinstance(func, ast.Name) else getattr(func, "attr", ""))
    if slot is None or slot >= len(call.args):
        return None
    arg = call.args[slot]
    return arg.value if isinstance(arg, ast.Constant) and isinstance(arg.value, str) else None


def _positional_ids(tree: ast.AST) -> set[str]:
    """Ids passed positionally to a helper whose parameter is named ``check_id``, as
    the GraphQL check passes "graphql-field-suggestion" to its ``_finding``."""
    slots = _id_slots(tree)
    return {i for call in ast.walk(tree) if isinstance(call, ast.Call)
            and (i := _positional_id(call, slots)) is not None}


def emitted_ids() -> set[str]:
    ids: set[str] = set(_TEMPLATED_IDS)
    for p in _files():
        text = p.read_text()
        ids |= set(_ID.findall(text)) | set(_EMIT.findall(text)) | _positional_ids(ast.parse(text))
    return ids


#: Calls that build a finding: the dataclass, the shared builder, and the checks' own
#: ``_finding``-style helpers (which take the severity positionally).
_BUILDERS = ("Finding", "finding_for_input")


def _builds_finding(call: ast.Call) -> bool:
    func = call.func
    name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
    return name in _BUILDERS or (name.startswith("_") and name.endswith("finding"))


def _severities(node: ast.AST | None,
                local: dict[str, list[ast.AST]] | None = None) -> list[tuple[str, str]]:
    """(severity, branch key) for a ``Severity.X`` literal or a conditional of them,
    or a local variable the enclosing function assigns them to (``severity =
    Severity.CRITICAL if executed else Severity.HIGH`` read as a name hid file-upload's
    Critical branch, proof run); the key pairs each arm with the same arm of a
    conditional cvss."""
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
            and node.value.id == "Severity":
        return [(node.attr.lower(), "")]
    if isinstance(node, ast.IfExp):
        test = ast.dump(node.test)
        return ([(s, f"{test}:1") for s, _ in _severities(node.body)]
                + [(s, f"{test}:0") for s, _ in _severities(node.orelse)])
    if isinstance(node, ast.Name) and local:
        return [s for value in local.get(node.id, []) for s in _severities(value)]
    return []


def _locals_by_call(tree: ast.AST) -> dict[int, dict[str, list[ast.AST]]]:
    """For each call, the plain ``name = value`` assignments of the innermost
    function around it."""
    out: dict[int, dict[str, list[ast.AST]]] = {}
    for fn in ast.walk(tree):  # outer functions first, so inner ones overwrite
        if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        assigned: dict[str, list[ast.AST]] = {}
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        assigned.setdefault(target.id, []).append(node.value)
        for node in ast.walk(fn):
            if isinstance(node, ast.Call):
                out[id(node)] = assigned
    return out


def _vectors(node: ast.AST | None) -> list[tuple[str, str]]:
    """(preset name, branch key) for ``NAME``, ``cvss.NAME`` or ``self.cvss`` (as
    ``self``), or a conditional of them."""
    if isinstance(node, ast.Name):
        return [(node.id, "")]
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return [("self" if node.value.id == "self" else node.attr, "")]
    if isinstance(node, ast.IfExp):
        test = ast.dump(node.test)
        return ([(v, f"{test}:1") for v, _ in _vectors(node.body)]
                + [(v, f"{test}:0") for v, _ in _vectors(node.orelse)])
    return []


def _class_attrs(cls: ast.ClassDef) -> dict[str, ast.AST]:
    attrs: dict[str, ast.AST] = {}
    for stmt in cls.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 \
                and isinstance(stmt.targets[0], ast.Name):
            attrs[stmt.targets[0].id] = stmt.value
    return attrs


def emitted_branches() -> list[tuple[str, str, str, str]]:
    """Every literal (check id, severity, CVSS preset name, file:line) a finding is
    built with. The preset is the call's ``cvss=`` (``self`` meaning the class's own),
    else the enclosing class's ``cvss``; "" when neither is known. Severities chosen
    at run time (a helper's return value, a feed's label) are not literals and are
    left to the runtime guard in tests/conftest.py."""
    out: list[tuple[str, str, str, str]] = []
    for path in _files():
        tree = ast.parse(path.read_text())
        slots = _id_slots(tree)
        local_of = _locals_by_call(tree)
        rel = path.relative_to(_ROOT).as_posix()
        scopes: list[tuple[ast.AST, dict[str, ast.AST]]] = [(tree, {})]
        scopes += [(n, _class_attrs(n)) for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]
        seen: set[int] = set()
        for scope, attrs in reversed(scopes):  # innermost class claims its calls first
            cls_id = attrs.get("check_id")
            cls_cvss = _vectors(attrs.get("cvss"))
            for call in ast.walk(scope):
                if not isinstance(call, ast.Call) or id(call) in seen or not _builds_finding(call):
                    continue
                seen.add(id(call))
                kw = {k.arg: k.value for k in call.keywords if k.arg}
                cid = kw.get("check_id", cls_id)
                if isinstance(cid, ast.Attribute) and getattr(cid.value, "id", "") == "self":
                    cid = cls_id  # check_id=self.check_id
                if (positional := _positional_id(call, slots)) is not None:
                    cid = ast.Constant(positional)
                if not (isinstance(cid, ast.Constant) and isinstance(cid.value, str)):
                    continue
                local = local_of.get(id(call))
                sevs = _severities(kw.get("severity"), local)
                if not sevs:
                    sevs = [s for a in call.args for s in _severities(a, local)]
                vecs = _vectors(kw["cvss"]) if "cvss" in kw else cls_cvss
                vecs = [(cls_cvss[0][0] if v == "self" and cls_cvss else v, k) for v, k in vecs]
                for sev, skey in sevs:
                    names = [v for v, k in vecs if not k or not skey or k == skey] or [""]
                    out.extend((cid.value, sev, name, f"{rel}:{call.lineno}") for name in names)
    return out
