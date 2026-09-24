"""Import a WADL description of a REST service.

WADL is the XML answer to the question OpenAPI later answered better, and it survives
in Java and .NET estates where a framework emitted it automatically years ago and
nobody replaced it. It describes exactly what this scanner needs — resources, methods,
and the parameters of each — so a service that has one need not be crawled blind.

Deliberately small: WADL's expressive parts (representations, faults, grammars in a
referenced schema) describe responses and error shapes, not what a client may send.
Resources, methods, and query/path/header parameters are the whole attack surface,
and that is what is read here.
"""

from __future__ import annotations

from urllib.parse import urljoin, urlsplit

from scanner.inputs import InjectableInput, InputLocation

from .model import ImportResult, Operation

_WADL_NS = "http://wadl.dev.java.net/2009/02"

_SAMPLE_BY_TYPE = {
    "int": "1", "integer": "1", "long": "1", "short": "1",
    "decimal": "1.0", "float": "1.0", "double": "1.0",
    "boolean": "true",
    "date": "2024-01-15", "dateTime": "2024-01-15T10:30:00Z",
}

_STYLE_TO_LOCATION = {
    "query": InputLocation.QUERY,
    "template": InputLocation.PATH,
    "header": InputLocation.HEADER,
}

_MAX_OPERATIONS = 300


def _local(tag: object) -> str:
    text = str(tag)
    return text.rsplit("}", 1)[-1] if "}" in text else text


def looks_like_wadl(text: str) -> bool:
    """Whether ``text`` is a WADL document, judged on its root element."""
    stripped = text.lstrip("﻿").strip()
    if not stripped.startswith("<"):
        return False
    try:
        from lxml import etree

        from .wsdl import _parser

        root = etree.fromstring(stripped.encode("utf-8", errors="replace"), parser=_parser())
    except Exception:  # noqa: BLE001
        return False
    return _local(getattr(root, "tag", "")) == "application" and (
        _WADL_NS in str(getattr(root, "tag", "")) or root.find(".//{*}resources") is not None
    )


def _sample(param) -> str:  # type: ignore[no-untyped-def]
    """The document's own default or first option, else a value of the right type."""
    default = param.get("default")
    if default:
        return str(default)
    option = param.find("{*}option")
    if option is not None and option.get("value"):
        return str(option.get("value"))
    kind = str(param.get("type") or "string").rsplit(":", 1)[-1]
    return _SAMPLE_BY_TYPE.get(kind, "test")


def parse_wadl(document: str, base_url: str | None = None) -> ImportResult:
    """Turn a WADL into operations and injectable inputs."""
    from lxml import etree

    from .wsdl import _parser

    result = ImportResult()
    try:
        root = etree.fromstring(
            document.encode("utf-8", errors="replace"), parser=_parser()
        )
    except Exception as exc:  # noqa: BLE001
        result.warnings.append(f"the WADL could not be parsed: {type(exc).__name__}: {exc}")
        return result

    resources = root.find(".//{*}resources")
    declared_base = (resources.get("base") if resources is not None else "") or ""
    base = _base(declared_base, base_url)
    if not base:
        result.warnings.append(
            "the WADL declares no resource base; set the target URL to the API's base URL"
        )

    seen_endpoints: set[str] = set()
    for resource, path, inherited in _walk(resources, ""):
        for method in resource:
            if _local(method.tag) != "method":
                continue
            verb = str(method.get("name") or "GET").upper()
            if len(result.operations) >= _MAX_OPERATIONS:
                result.warnings.append(
                    f"stopped after {_MAX_OPERATIONS} operations; narrow the selection "
                    "to test the rest"
                )
                result.count_inputs_per_operation()
                return result

            params = [*inherited]
            request = method.find("{*}request")
            if request is not None:
                params.extend(p for p in request if _local(p.tag) == "param")

            samples = {
                str(p.get("name")): _sample(p)
                for p in params
                if p.get("name") and p.get("style") == "template"
            }
            concrete = base + _fill(path, samples)
            operation = Operation(
                method=verb, path=path or "/", url=concrete,
                summary=str(method.get("id") or ""),
            )
            result.operations.append(operation)
            if verb == "GET" and concrete.startswith("http") and concrete not in seen_endpoints:
                seen_endpoints.add(concrete)
                result.endpoints.append(concrete)

            for param in params:
                name = param.get("name")
                location = _STYLE_TO_LOCATION.get(str(param.get("style") or "query"))
                if not name or location is None:
                    continue
                url = (
                    base + _fill(path, samples, keep=str(name))
                    if location is InputLocation.PATH
                    else concrete
                )
                result.inputs.append(InjectableInput(
                    url=url, method=verb, location=location, name=str(name),
                    example_value=_sample(param), operation=operation.key,
                ))
    result.count_inputs_per_operation()
    return result


def _walk(node, prefix: str):  # type: ignore[no-untyped-def]
    """Every ``<resource>``, with its full path and the params it inherits.

    WADL nests resources, and a parent's template parameters apply to every child —
    reading only the leaf would drop the ``{id}`` that makes the URL valid.
    """
    if node is None:
        return
    for child in node:
        if _local(child.tag) != "resource":
            continue
        path = prefix.rstrip("/") + "/" + str(child.get("path") or "").lstrip("/")
        own = [p for p in child if _local(p.tag) == "param"]
        yield child, path.rstrip("/") or "/", own
        for nested, nested_path, nested_params in _walk(child, path):
            yield nested, nested_path, [*own, *nested_params]


def _fill(path: str, samples: dict, keep: str | None = None) -> str:
    out = path
    for name, value in samples.items():
        if name != keep:
            out = out.replace("{" + name + "}", value)
    return out


def _base(declared: str, override: str | None) -> str:
    """The operator's URL wins: a WADL carries the address of wherever it was
    generated, and that is frequently not the host the scan was authorized for."""
    if override:
        parts = urlsplit(override)
        if parts.path not in ("", "/"):
            return override.rstrip("/")
        if declared:
            return urljoin(override, urlsplit(declared).path or "/").rstrip("/")
        return override.rstrip("/")
    return declared.rstrip("/")
