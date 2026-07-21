"""Import an OpenAPI 3.x / Swagger 2.0 spec into injectable inputs.

Modern targets are APIs, not HTML you can spider — so instead of crawling, we read
the spec and hand the detection engine the same :class:`InjectableInput` objects the
crawler would produce: one per query/path parameter and per JSON body field, with
sample values filled for the non-target parameters so requests are well-formed.

Every existing check then runs against the API unchanged. Parsing only — no network,
so this stays on the intelligence side of the boundary; the produced inputs still go
through the scope-guarded prober when probed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint

_METHODS = ("get", "post", "put", "patch", "delete")
_SAMPLE_BY_TYPE = {"integer": "1", "number": "1", "boolean": "true", "string": "test"}
_MAX_INPUTS = 2000


@dataclass
class ImportResult:
    inputs: list[InjectableInput] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)


def load_spec(text: str) -> dict:
    """Parse a spec document that may be JSON or YAML."""
    try:
        doc = json.loads(text)
    except ValueError:
        import yaml

        doc = yaml.safe_load(text)
    return doc if isinstance(doc, dict) else {}


def parse_openapi(spec: str | dict, base_url: str | None = None) -> ImportResult:
    doc = spec if isinstance(spec, dict) else load_spec(spec)
    if not isinstance(doc, dict) or "paths" not in doc:
        return ImportResult()
    base = _base_url(doc, base_url)
    result = ImportResult()
    seen_endpoints: set[str] = set()

    for path, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        for method in _METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            params = [p for p in (shared + (op.get("parameters") or [])) if isinstance(p, dict)]
            path_samples = {
                p["name"]: _sample(p.get("schema") or p)
                for p in params
                if p.get("in") == "path" and p.get("name")
            }
            concrete = base + _fill_path(path, path_samples)
            endpoint = canonical_endpoint(concrete)
            if method == "get" and endpoint not in seen_endpoints:
                seen_endpoints.add(endpoint)
                result.endpoints.append(concrete)

            _add_param_inputs(result, doc, base, path, path_samples, params, method)
            _add_body_inputs(result, doc, base, path, path_samples, op, method)
            if len(result.inputs) >= _MAX_INPUTS:
                return result
    return result


def _add_param_inputs(  # type: ignore[no-untyped-def]
    result, doc, base, path, path_samples, params, method
):
    for p in params:
        loc, name = p.get("in"), p.get("name")
        if not name:
            continue
        if loc == "query":
            result.inputs.append(InjectableInput(
                url=base + _fill_path(path, path_samples), method=method.upper(),
                location=InputLocation.QUERY, name=name,
                example_value=_sample(p.get("schema") or p),
            ))
        elif loc == "path":
            result.inputs.append(InjectableInput(
                url=base + _fill_path(path, path_samples, keep=name), method=method.upper(),
                location=InputLocation.PATH, name=name, example_value=path_samples.get(name, "1"),
            ))
        elif loc == "body":  # Swagger 2.0 body parameter
            for pname, samples in _schema_fields(doc, p.get("schema")):
                result.inputs.append(_json_input(base, path, path_samples, method, pname, samples))


def _add_body_inputs(result, doc, base, path, path_samples, op, method):  # type: ignore[no-untyped-def]
    body = op.get("requestBody")
    if not isinstance(body, dict):
        return
    content = body.get("content") or {}
    schema = None
    for ctype, media in content.items():
        if "json" in ctype and isinstance(media, dict):
            schema = media.get("schema")
            break
    if schema is None:
        return
    for pname, samples in _schema_fields(doc, schema):
        result.inputs.append(_json_input(base, path, path_samples, method, pname, samples))


def _json_input(base, path, path_samples, method, name, samples):  # type: ignore[no-untyped-def]
    return InjectableInput(
        url=base + _fill_path(path, path_samples),
        method=(method.upper() if method.upper() != "GET" else "POST"),
        location=InputLocation.JSON_POINTER, name=name,
        example_value=samples.get(name, "test"),
        siblings={k: v for k, v in samples.items() if k != name},
    )


def _schema_fields(doc, schema) -> list[tuple[str, dict[str, str]]]:
    """Resolve a (possibly $ref'd) object schema to (field_name, {all_field: sample})."""
    schema = _resolve(doc, schema)
    if not isinstance(schema, dict):
        return []
    props = schema.get("properties")
    if not isinstance(props, dict):
        return []
    samples = {name: _sample(_resolve(doc, sub)) for name, sub in props.items()}
    return [(name, samples) for name in props]


def _resolve(doc, schema):  # type: ignore[no-untyped-def]
    if isinstance(schema, dict) and "$ref" in schema:
        ref = schema["$ref"]
        if ref.startswith("#/"):
            node = doc
            for part in ref[2:].split("/"):
                if isinstance(node, dict) and part in node:
                    node = node[part]
                else:
                    return {}
            return node
    return schema


def _sample(schema) -> str:
    if not isinstance(schema, dict):
        return "1"
    if schema.get("example") is not None:
        return str(schema["example"])
    if schema.get("enum"):
        return str(schema["enum"][0])
    return _SAMPLE_BY_TYPE.get(schema.get("type", "string"), "test")


def _fill_path(path: str, samples: dict[str, str], keep: str | None = None) -> str:
    out = path
    for name, sample in samples.items():
        if name != keep:
            out = out.replace("{" + name + "}", sample)
    return out


def _base_url(doc: dict, override: str | None) -> str:
    servers = doc.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        url = servers[0].get("url", "")
        if urlsplit(url).scheme:
            return url.rstrip("/")
        if override and url:
            return urljoin(override.rstrip("/") + "/", url.lstrip("/")).rstrip("/")
    host = doc.get("host")
    if host:
        scheme = (doc.get("schemes") or ["https"])[0]
        return f"{scheme}://{host}{doc.get('basePath', '') or ''}".rstrip("/")
    return (override or "").rstrip("/")
