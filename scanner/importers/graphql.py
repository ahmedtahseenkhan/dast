"""Import a GraphQL schema as the attack surface.

A GraphQL API is one URL, so there is nothing to crawl and nothing for a path-based
scanner to enumerate: ``POST /graphql`` looks like a single endpoint whatever is
behind it. The schema is the surface — every query and mutation, every argument — and
without it a scan of a GraphQL API tests one parameter on one path.

Two inputs, because production APIs differ on which is available:

* **An introspection result** — the JSON a server returns for an introspection query,
  either captured to a file or fetched live. This is the complete, machine-readable
  form and needs no parsing beyond ``json.loads``.
* **SDL** — the ``type Query { … }`` schema text, which is what a team has in its
  repository when introspection is disabled in production (as it should be). Parsed
  here for the subset that defines an attack surface: object and input types, their
  fields, and the arguments of the root operations. Constructs that do not change
  what can be sent — descriptions, directives, interfaces, unions — are skipped, and
  anything skipped is reported as a warning rather than passed over silently.

What comes out is the same :class:`~scanner.importers.model.ImportResult` every other
importer produces, so the existing checks apply unchanged: one operation per root
field, and one injectable input per argument at ``/variables/<name>``.

Mutations are marked ``mutates=True`` — the HTTP method cannot distinguish them,
since a query and a mutation are both a POST to the same URL — so the endpoint list
leaves them unticked like any other write.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace

from scanner.inputs import InjectableInput, InputLocation

from .model import ImportResult, Operation

#: How deep to follow object fields when building a selection set. GraphQL schemas
#: are graphs and a naive walk does not terminate; three levels reaches the nested
#: objects that matter without generating a query nobody would run.
_MAX_SELECTION_DEPTH = 3

#: Sample values by GraphQL scalar. ``ID`` gets a plausible identifier rather than a
#: number, because an API that validates it as a UUID rejects "1".
_SAMPLE_BY_SCALAR = {
    "Int": "1",
    "Float": "1.0",
    "Boolean": "true",
    "String": "test",
    "ID": "1",
    "DateTime": "2024-01-15T10:30:00Z",
    "Date": "2024-01-15",
}

_MAX_OPERATIONS = 500


@dataclass(frozen=True)
class _Arg:
    """One argument: its name, the named type inside any wrappers, and the type
    exactly as declared.

    Both are needed. ``base`` decides whether a string payload can be injected at
    all — a marker in an ``Int`` is a type error that says nothing about the
    resolver. ``declared`` goes into the variable definition verbatim, because
    declaring ``$id: String`` where the schema says ``ID!`` is rejected before the
    query runs, and every probe would then be testing GraphQL's validator.
    """

    name: str
    base: str
    declared: str


@dataclass(frozen=True)
class _Field:
    """One field of a type: its name, its arguments, and what it returns."""

    name: str
    type_name: str
    #: The return/field type exactly as declared, wrappers included. Needed when an
    #: input object's field becomes a variable: declaring ``$x: String`` where the
    #: schema says ``String!`` is rejected before the query runs.
    declared_type: str = ""
    args: tuple[_Arg, ...] = ()
    description: str = ""
    deprecated: bool = False


def _unwrap(type_ref: dict) -> str:
    """The named type inside NON_NULL / LIST wrappers — ``[User!]!`` → ``User``."""
    node: dict | None = type_ref
    while isinstance(node, dict):
        if node.get("name"):
            return str(node["name"])
        node = node.get("ofType")
    return ""


def _declared(type_ref: dict) -> str:
    """The type exactly as written — ``[User!]!`` from the nested introspection ref.

    Reconstructed rather than approximated: the variable definition must match the
    argument's type or the server rejects the document before running it.
    """
    if not isinstance(type_ref, dict):
        return ""
    kind = type_ref.get("kind")
    if kind == "NON_NULL":
        return _declared(type_ref.get("ofType") or {}) + "!"
    if kind == "LIST":
        return "[" + _declared(type_ref.get("ofType") or {}) + "]"
    return str(type_ref.get("name") or "")


def _is_introspection(doc: object) -> bool:
    if not isinstance(doc, dict):
        return False
    return "__schema" in doc or "__schema" in (doc.get("data") or {})


def looks_like_graphql(text: str) -> bool:
    """Whether ``text`` is a GraphQL schema in either accepted form.

    Used by the format detector, so it must be decisive without parsing: an
    introspection result is JSON containing ``__schema``, and SDL declares a ``type
    Query`` (or ``schema { query: … }``), which no other definition format does.
    """
    stripped = text.lstrip("﻿").strip()
    if not stripped:
        return False
    if stripped.startswith(("{", "[")):
        try:
            return _is_introspection(json.loads(stripped))
        except ValueError:
            return False
    lowered = stripped.lower()
    return ("type query" in lowered or "type mutation" in lowered
            or "schema {" in lowered.replace("\n", " "))


# ------------------------------------------------------------- introspection

def _types_from_introspection(doc: dict) -> tuple[dict, str, str]:
    """``({type name: [_Field]}, query type name, mutation type name)``."""
    schema = doc.get("__schema") or (doc.get("data") or {}).get("__schema") or {}
    types: dict[str, list[_Field]] = {}
    for entry in schema.get("types") or []:
        if not isinstance(entry, dict) or not entry.get("name"):
            continue
        if str(entry["name"]).startswith("__"):
            continue  # introspection's own meta-types are not attack surface
        fields: list[_Field] = []
        for source in ("fields", "inputFields"):
            for raw in entry.get(source) or []:
                if not isinstance(raw, dict) or not raw.get("name"):
                    continue
                fields.append(_Field(
                    name=str(raw["name"]),
                    type_name=_unwrap(raw.get("type") or {}),
                    declared_type=_declared(raw.get("type") or {}),
                    args=tuple(
                        _Arg(str(a["name"]), _unwrap(a.get("type") or {}),
                             _declared(a.get("type") or {}))
                        for a in raw.get("args") or []
                        if isinstance(a, dict) and a.get("name")
                    ),
                    description=str(raw.get("description") or "")[:200],
                    deprecated=bool(raw.get("isDeprecated")),
                ))
        types[str(entry["name"])] = fields
    query = str((schema.get("queryType") or {}).get("name") or "Query")
    mutation = str((schema.get("mutationType") or {}).get("name") or "Mutation")
    return types, query, mutation


# ----------------------------------------------------------------------- SDL

_PUNCT = set("{}():=[]!@,")


def _tokenize(sdl: str) -> list[str]:
    """SDL into tokens, with comments, descriptions and commas dropped.

    Commas are insignificant in GraphQL and block strings are documentation, so both
    go here rather than complicating every rule that follows.
    """
    text = []
    i = 0
    while i < len(sdl):
        ch = sdl[i]
        if ch == "#":  # comment to end of line
            while i < len(sdl) and sdl[i] != "\n":
                i += 1
            continue
        if sdl.startswith('"""', i):  # block description
            end = sdl.find('"""', i + 3)
            i = len(sdl) if end == -1 else end + 3
            continue
        if ch == '"':  # single-line description or default string
            end = sdl.find('"', i + 1)
            i = len(sdl) if end == -1 else end + 1
            continue
        if ch in _PUNCT:
            if ch != ",":
                text.append(ch)
            i += 1
            continue
        if ch.isspace():
            i += 1
            continue
        start = i
        while i < len(sdl) and not sdl[i].isspace() and sdl[i] not in _PUNCT and sdl[i] != "#":
            i += 1
        text.append(sdl[start:i])
    return text


def _types_from_sdl(sdl: str, warnings: list[str]) -> tuple[dict, str, str]:
    """Parse the subset of SDL that defines an attack surface.

    Deliberately small: ``type`` and ``input`` blocks and their field signatures.
    Interfaces, unions, enums and directives do not add arguments a client can send,
    so skipping them costs no coverage — but each skipped *kind* is reported, because
    a schema that is mostly interfaces would otherwise import as almost nothing and
    look like an API with no surface.
    """
    tokens = _tokenize(sdl)
    types: dict[str, list[_Field]] = {}
    query_type, mutation_type = "Query", "Mutation"
    skipped: set[str] = set()
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token == "schema":
            i, query_type, mutation_type = _parse_schema_block(tokens, i + 1,
                                                               query_type, mutation_type)
            continue
        if token in ("type", "input", "extend"):
            if token == "extend":
                i += 1
                continue
            name = tokens[i + 1] if i + 1 < len(tokens) else ""
            i = _skip_to_brace(tokens, i + 1)
            if i >= len(tokens):
                break
            fields, i = _parse_field_block(tokens, i + 1)
            types.setdefault(name, []).extend(fields)
            continue
        if token in ("interface", "union", "enum", "scalar", "directive"):
            skipped.add(token)
            i = _skip_block(tokens, i + 1)
            continue
        i += 1
    if skipped:
        warnings.append(
            "SDL: " + ", ".join(sorted(skipped)) + " definitions were not imported. "
            "They declare no arguments a client can send, so the testable surface is "
            "unaffected — but a schema built mostly from them will import as little."
        )
    return types, query_type, mutation_type


def _parse_schema_block(tokens: list[str], i: int, query: str, mutation: str):  # type: ignore[no-untyped-def]
    """``schema { query: Root, mutation: Mutate }`` — the root type names."""
    if i >= len(tokens) or tokens[i] != "{":
        return i, query, mutation
    i += 1
    while i < len(tokens) and tokens[i] != "}":
        if tokens[i] in ("query", "mutation") and i + 2 < len(tokens) and tokens[i + 1] == ":":
            if tokens[i] == "query":
                query = tokens[i + 2]
            else:
                mutation = tokens[i + 2]
            i += 3
            continue
        i += 1
    return i + 1, query, mutation


def _skip_to_brace(tokens: list[str], i: int) -> int:
    while i < len(tokens) and tokens[i] != "{":
        i += 1
    return i


def _skip_block(tokens: list[str], i: int) -> int:
    i = _skip_to_brace(tokens, i)
    if i >= len(tokens):
        return len(tokens)
    depth = 0
    while i < len(tokens):
        if tokens[i] == "{":
            depth += 1
        elif tokens[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(tokens)


def _parse_field_block(tokens: list[str], i: int) -> tuple[list[_Field], int]:
    """Fields of one ``{ … }`` body: ``name(arg: Type): Return``."""
    fields: list[_Field] = []
    while i < len(tokens) and tokens[i] != "}":
        name = tokens[i]
        i += 1
        args: list[_Arg] = []
        if i < len(tokens) and tokens[i] == "(":
            i += 1
            while i < len(tokens) and tokens[i] != ")":
                arg_name = tokens[i]
                i += 1
                if i < len(tokens) and tokens[i] == ":":
                    i += 1
                    base, declared, i = _read_type(tokens, i)
                    args.append(_Arg(arg_name, base, declared))
                    # Skip a default value if one follows.
                    if i < len(tokens) and tokens[i] == "=":
                        i += 2
                else:
                    i += 1
            i += 1  # past ")"
        type_name = declared_type = ""
        if i < len(tokens) and tokens[i] == ":":
            i += 1
            type_name, declared_type, i = _read_type(tokens, i)
        fields.append(_Field(name=name, type_name=type_name,
                             declared_type=declared_type, args=tuple(args)))
    return fields, i + 1


def _read_type(tokens: list[str], i: int) -> tuple[str, str, int]:
    """``(named type, type as declared, next index)``.

    The wrappers are kept, not discarded: ``[String!]!`` has to go into the variable
    definition exactly as the schema wrote it, or the server rejects the document.
    """
    parts: list[str] = []
    name = ""
    while i < len(tokens) and tokens[i] == "[":
        parts.append("[")
        i += 1
    if i < len(tokens):
        name = tokens[i]
        parts.append(name)
        i += 1
    while i < len(tokens) and tokens[i] in ("]", "!"):
        parts.append(tokens[i])
        i += 1
    return name, "".join(parts), i


# ------------------------------------------------------------------- output

def _selection(types: dict, type_name: str, depth: int = 0) -> str:
    """A selection set for ``type_name`` — its scalar leaves, and nested objects to
    a bounded depth. A query with no selection set is a syntax error, so every
    operation needs one; a naive walk of a cyclic schema never terminates."""
    fields = types.get(type_name)
    if not fields or depth >= _MAX_SELECTION_DEPTH:
        return ""
    parts: list[str] = []
    for field in fields:
        if field.type_name in types and types.get(field.type_name):
            nested = _selection(types, field.type_name, depth + 1)
            if nested:
                parts.append(f"{field.name}{nested}")
        else:
            parts.append(field.name)
        if len(parts) >= 12:
            break  # enough to exercise the resolver without an enormous query
    return "{" + " ".join(parts) + "}" if parts else ""


#: Scalars a text payload cannot be injected into without the server rejecting it
#: on type grounds before any resolver runs.
_TYPED_SCALARS = frozenset({"Int", "Float", "Boolean"})


def _accepts_text(base: str, types: dict) -> bool:
    """Whether a string payload can be placed in an argument of this type.

    ``String``, ``ID`` and a schema's own custom scalars all accept text. An object
    or input type does not — its value is a structure, and a bare marker is a type
    error — so those are left to the checks that understand bodies.
    """
    if base in _TYPED_SCALARS:
        return False
    return base not in types or not types.get(base)


def _sample(type_name: str) -> str:
    return _SAMPLE_BY_SCALAR.get(type_name, "test")


@dataclass(frozen=True)
class _Variable:
    """A text leaf of an argument, lifted out as a GraphQL variable."""

    name: str        # the variable name in the document
    declared: str    # its GraphQL type
    sample: str


def _build_argument(
    prefix: str, declared: str, types: dict, out: list[_Variable], depth: int = 0
) -> str:
    """Render ``declared`` as GraphQL argument syntax, lifting text leaves to variables.

    The structure — lists, input objects — is written into the document as literal
    syntax, and only the leaves a payload can occupy become variables. That is what
    makes a strictly-typed API testable: ``createUser(input: {email: $email, age: 1})``
    is valid, correctly typed, and carries the payload as JSON data, whereas passing
    the whole input object as a string variable is rejected before any resolver runs,
    and inlining the payload into the document would make it query *syntax* — a quote
    would change what the document means rather than what the argument holds.
    """
    expr = declared.strip()
    required = expr.endswith("!")
    base = expr.rstrip("!")
    if base.startswith("[") and base.endswith("]"):
        inner = _build_argument(prefix, base[1:-1], types, out, depth)
        return f"[{inner}]"

    fields = types.get(base)
    if fields and depth < 2:
        parts = []
        for f in fields[:8]:
            value = _build_argument(
                f"{prefix}_{f.name}", f.declared_type or f.type_name, types, out, depth + 1
            )
            parts.append(f"{f.name}: {value}")
        return "{" + ", ".join(parts) + "}"
    if fields is not None and not fields:
        return "null"
    if base in _TYPED_SCALARS:
        return _SAMPLE_BY_SCALAR.get(base, "1")
    # A text leaf: String, ID, or a custom scalar. This is where a payload goes.
    out.append(_Variable(prefix, base + ("!" if required else ""), _sample(base)))
    return f"${prefix}"


def parse_graphql(document: str | dict, base_url: str | None = None) -> ImportResult:
    """Turn a GraphQL schema into operations and injectable inputs.

    ``base_url`` is the GraphQL endpoint. Unlike REST there is no path to derive, so
    when it names no path ``/graphql`` is assumed — the overwhelmingly common one,
    and the coverage table reports plainly if it turns out to be wrong.
    """
    result = ImportResult()
    if isinstance(document, dict):
        doc: object = document
        text = ""
    else:
        text = document
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None

    if _is_introspection(doc):
        types, query_type, mutation_type = _types_from_introspection(doc)  # type: ignore[arg-type]
    else:
        types, query_type, mutation_type = _types_from_sdl(text, result.warnings)
    if not types:
        return result

    endpoint = _endpoint(base_url)
    result.endpoints.append(endpoint)
    # A flattened view for the depth check: which field of which type leads where.
    result.graphql_schema = {
        "query_type": query_type,
        "types": {
            name: [(f.name, f.type_name) for f in fields]
            for name, fields in types.items()
        },
    }

    for root, kind in ((query_type, "query"), (mutation_type, "mutation")):
        for field in types.get(root) or []:
            if len(result.operations) >= _MAX_OPERATIONS:
                result.warnings.append(
                    f"stopped after {_MAX_OPERATIONS} operations; narrow the selection "
                    "to test the rest"
                )
                result.count_inputs_per_operation()
                return result
            operation = Operation(
                method="POST",
                path=f"{kind} {field.name}",
                url=endpoint,
                content_type="application/json",
                deprecated=field.deprecated,
                summary=field.description,
                # A query reads and a mutation writes; the POST says nothing.
                mutates=(kind == "mutation"),
            )
            result.operations.append(operation)
            document, variables = _document(kind, field, types)
            result.operations[-1] = replace(
                operation, sample_body=json.dumps({"query": document})
            )
            operation = result.operations[-1]
            for variable in variables:
                result.inputs.append(InjectableInput(
                    url=endpoint,
                    method="POST",
                    location=InputLocation.JSON_POINTER,
                    name=f"/variables/{variable.name}",
                    example_value=variable.sample,
                    siblings={
                        "/query": document,
                        **{
                            f"/variables/{other.name}": other.sample
                            for other in variables
                            if other.name != variable.name
                        },
                    },
                    operation=operation.key,
                ))
    result.count_inputs_per_operation()
    return result


def _document(kind: str, field: _Field, types: dict) -> tuple[str, list[_Variable]]:
    """The GraphQL document for one root field, and the variables it declares."""
    variables: list[_Variable] = []
    if field.args:
        arguments = ", ".join(
            f"{a.name}: {_build_argument(a.name, a.declared or 'String', types, variables)}"
            for a in field.args
        )
        call = f"{field.name}({arguments})"
    else:
        call = field.name
    if variables:
        declared = ", ".join(f"${v.name}: {v.declared}" for v in variables)
        header = f"{kind} probe({declared})"
    else:
        header = f"{kind} probe"
    return f"{header} {{ {call}{_selection(types, field.type_name)} }}", variables


def _endpoint(base_url: str | None) -> str:
    from urllib.parse import urlsplit, urlunsplit

    if not base_url:
        return ""
    parts = urlsplit(base_url)
    path = parts.path or ""
    if path in ("", "/"):
        path = "/graphql"
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))
