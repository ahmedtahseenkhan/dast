"""Import a RAML 1.0 (or 0.8) API description.

RAML lost to OpenAPI but is still what some teams have, usually because a design tool
produced it and the service outlived the tool. It nests resources by path, which makes
it the only supported format where an endpoint's full path is assembled from the
document's shape rather than written out.

Mapped onto the same result every other importer produces. RAML's traits, resource
types and library ``!include`` directives are not expanded — they compose descriptions
rather than adding parameters a client can send, and an ``!include`` points at a file
this parser has no business fetching. Anything skipped is reported.
"""

from __future__ import annotations

from scanner.inputs import InjectableInput, InputLocation

from .model import ImportResult, Operation

_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")

_SAMPLE_BY_TYPE = {
    "integer": "1", "number": "1.0", "boolean": "true",
    "date-only": "2024-01-15", "datetime": "2024-01-15T10:30:00Z",
    "file": "test",
}

_MAX_OPERATIONS = 300
_MAX_DEPTH = 8


def looks_like_raml(text: str) -> bool:
    """RAML announces itself: every document starts ``#%RAML <version>``."""
    return text.lstrip("﻿").lstrip().startswith("#%RAML")


def _sample(spec: object) -> str:
    """A value for one declared parameter."""
    if not isinstance(spec, dict):
        return "test"
    for key in ("example", "default"):
        if spec.get(key) is not None:
            return str(spec[key])
    enum = spec.get("enum")
    if isinstance(enum, list) and enum:
        return str(enum[0])
    return _SAMPLE_BY_TYPE.get(str(spec.get("type") or "string"), "test")


def _base_url(doc: dict, override: str | None) -> str:
    """``baseUri`` with its ``{version}`` filled, or the operator's URL.

    As with every other format the operator's URL wins where it names a path: a
    document carries the address it was written against, which is routinely not the
    host the scan was authorized for.
    """
    declared = str(doc.get("baseUri") or "")
    if declared and doc.get("version"):
        declared = declared.replace("{version}", str(doc["version"]))
    if override:
        from urllib.parse import urlsplit, urlunsplit

        given = urlsplit(override)
        if given.path not in ("", "/"):
            return override.rstrip("/")
        if declared:
            declared_parts = urlsplit(declared)
            return urlunsplit(
                (given.scheme, given.netloc, declared_parts.path, "", "")
            ).rstrip("/")
        return override.rstrip("/")
    return declared.rstrip("/")


def parse_raml(document: str | dict, base_url: str | None = None) -> ImportResult:
    """Turn a RAML document into operations and injectable inputs."""
    result = ImportResult()
    if isinstance(document, dict):
        doc: object = document
    else:
        try:
            import yaml

            # RAML uses YAML tags (!include, !!null); the safe loader refuses unknown
            # ones, so they are ignored rather than allowed to abort the whole parse.
            class _Loader(yaml.SafeLoader):
                pass

            _Loader.add_multi_constructor("!", lambda loader, suffix, node: None)
            doc = yaml.load(document, Loader=_Loader)  # noqa: S506 — SafeLoader subclass
        except Exception as exc:  # noqa: BLE001
            result.warnings.append(
                f"the RAML could not be parsed: {type(exc).__name__}: {exc}"
            )
            return result
    if not isinstance(doc, dict):
        return result

    if "!include" in (document if isinstance(document, str) else ""):
        result.warnings.append(
            "the RAML uses !include; the included files were not read, so resources "
            "declared there import with fewer parameters than they have"
        )

    base = _base_url(doc, base_url)
    seen: set[str] = set()
    _walk(doc, "", base, result, seen, doc.get("uriParameters") or {}, 0)
    result.count_inputs_per_operation()
    return result


def _walk(  # type: ignore[no-untyped-def]
    node: dict, path: str, base: str, result: ImportResult,
    seen: set, inherited: dict, depth: int,
) -> None:
    """Descend the resource tree, carrying each level's URI parameters down.

    A nested resource's full path is the concatenation of its ancestors' keys, and a
    parent's ``uriParameters`` apply to it — reading a leaf alone would leave ``{id}``
    unfilled and every request unsendable.
    """
    if depth > _MAX_DEPTH:
        return
    uri_params = {**inherited, **(node.get("uriParameters") or {})}

    for method in _METHODS:
        spec = node.get(method)
        if spec is None and method not in node:
            continue
        if len(result.operations) >= _MAX_OPERATIONS:
            return
        spec = spec if isinstance(spec, dict) else {}
        samples = {str(n): _sample(s) for n, s in uri_params.items()}
        concrete = base + _fill(path, samples)
        operation = Operation(
            method=method.upper(), path=path or "/", url=concrete,
            summary=str(spec.get("displayName") or spec.get("description") or "")[:200],
        )
        result.operations.append(operation)
        if method == "get" and concrete.startswith("http") and concrete not in seen:
            seen.add(concrete)
            result.endpoints.append(concrete)

        for name, param in (spec.get("queryParameters") or {}).items():
            result.inputs.append(InjectableInput(
                url=concrete, method=method.upper(), location=InputLocation.QUERY,
                name=str(name), example_value=_sample(param), operation=operation.key,
            ))
        for name, param in (spec.get("headers") or {}).items():
            result.inputs.append(InjectableInput(
                url=concrete, method=method.upper(), location=InputLocation.HEADER,
                name=str(name), example_value=_sample(param), operation=operation.key,
            ))
        for name in samples:
            result.inputs.append(InjectableInput(
                url=base + _fill(path, samples, keep=name),
                method=method.upper(), location=InputLocation.PATH,
                name=str(name), example_value=samples[name], operation=operation.key,
            ))

    for key, child in node.items():
        if isinstance(key, str) and key.startswith("/") and isinstance(child, dict):
            _walk(child, path + key, base, result, seen, uri_params, depth + 1)


def _fill(path: str, samples: dict, keep: str | None = None) -> str:
    out = path
    for name, value in samples.items():
        if name != keep:
            out = out.replace("{" + name + "}", value)
    return out
