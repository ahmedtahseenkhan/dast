"""Import a Postman v2.1 collection into injectable inputs.

Why this is worth more than another check: a Postman collection is the target's API
surface *as its own developers use it* — correct shapes, real parameter names,
endpoints reachable only through business logic a spider would never infer. Customers
already have the file. Handing us one widens coverage further than weeks of crawler
work would.

Produces the same :class:`~scanner.inputs.InjectableInput` objects the crawler and
the OpenAPI importer produce, so every existing check runs against the imported
surface unchanged. Parsing only — no network. The inputs still go through the
scope-guarded prober when probed, so importing a collection cannot widen scope.

Supported: nested item folders, both URL shapes (raw string and the structured
object), query parameters, `:path` variables, and all three body modes (raw JSON,
urlencoded, formdata). Templating (``{{baseUrl}}``) is resolved against the
collection's own variables, an optional environment export, and a ``base_url``
override, in that order of increasing precedence.
"""

from __future__ import annotations

import json
import re
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint

from .model import AuthScheme, ImportResult, Operation

_MAX_INPUTS = 2000
_TEMPLATE = re.compile(r"\{\{([^{}]+)\}\}")
#: Postman path segments use a leading colon, e.g. /users/:id
_PATH_VAR = re.compile(r"^:(.+)$")


def load_collection(text: str) -> dict:
    try:
        doc = json.loads(text)
    except ValueError:
        return {}
    return doc if isinstance(doc, dict) else {}


def _variables(doc: dict, environment: dict | str | None) -> dict[str, str]:
    """Collection variables, overlaid with an environment export if given.

    Postman exports both as ``[{"key": ..., "value": ...}]``. An environment is a
    separate file the operator exports alongside the collection; its values win,
    matching how Postman itself resolves them.
    """

    def pairs(node: Any) -> dict[str, str]:
        out: dict[str, str] = {}
        if isinstance(node, list):
            for entry in node:
                if isinstance(entry, dict) and entry.get("key"):
                    if entry.get("disabled") is True:
                        continue
                    out[str(entry["key"])] = str(entry.get("value", "") or "")
        return out

    variables = pairs(doc.get("variable"))
    if environment is not None:
        env_doc = environment
        if isinstance(env_doc, str):
            try:
                env_doc = json.loads(env_doc)
            except ValueError:
                env_doc = {}
        if isinstance(env_doc, dict):
            variables.update(pairs(env_doc.get("values") or env_doc.get("variable")))
    return variables


def _resolve(text: str, variables: dict[str, str]) -> str:
    """Substitute ``{{var}}`` references.

    An unresolved reference is left as-is rather than blanked: a URL containing a
    literal ``{{baseUrl}}`` fails scope evaluation loudly, whereas silently
    substituting an empty string produces a plausible-looking but wrong URL.
    """
    if not text:
        return text
    return _TEMPLATE.sub(
        lambda m: variables.get(m.group(1).strip(), m.group(0)), text
    )


def _walk_items(node: Any, out: list[dict]) -> None:
    """Flatten the (arbitrarily nested) folder tree into a list of requests."""
    if isinstance(node, list):
        for child in node:
            _walk_items(child, out)
    elif isinstance(node, dict):
        if isinstance(node.get("item"), list):  # a folder
            _walk_items(node["item"], out)
        elif isinstance(node.get("request"), (dict, str)):
            out.append(node)


def _url_parts(
    request: Any, variables: dict[str, str]
) -> tuple[str, dict[str, str], dict[str, str]]:
    """Return (url_without_query, query_params, path_variable_samples).

    Postman writes the URL either as a raw string or as a structured object; real
    exports contain both, sometimes in the same file.
    """
    url_node = request.get("url") if isinstance(request, dict) else request
    path_vars: dict[str, str] = {}

    if isinstance(url_node, str):
        raw = _resolve(url_node, variables)
        split = urlsplit(raw)
        query = _parse_query(split.query)
        return raw.split("?", 1)[0], query, path_vars

    if not isinstance(url_node, dict):
        return "", {}, {}

    for entry in url_node.get("variable") or []:
        if isinstance(entry, dict) and entry.get("key"):
            path_vars[str(entry["key"])] = _resolve(str(entry.get("value", "") or "1"), variables)

    query: dict[str, str] = {}
    for entry in url_node.get("query") or []:
        if isinstance(entry, dict) and entry.get("key") and entry.get("disabled") is not True:
            query[str(entry["key"])] = _resolve(str(entry.get("value", "") or ""), variables)

    raw = url_node.get("raw")
    if isinstance(raw, str) and raw:
        base = _resolve(raw, variables).split("?", 1)[0]
    else:
        base = _assemble_url(url_node, variables)
    return base, query, path_vars


def _assemble_url(url_node: dict, variables: dict[str, str]) -> str:
    protocol = _resolve(str(url_node.get("protocol") or "https"), variables)
    host = url_node.get("host")
    host_str = ".".join(host) if isinstance(host, list) else str(host or "")
    host_str = _resolve(host_str, variables)
    port = url_node.get("port")
    if port:
        host_str = f"{host_str}:{_resolve(str(port), variables)}"
    path = url_node.get("path")
    if isinstance(path, list):
        path_str = "/".join(_resolve(str(p), variables) for p in path)
    else:
        path_str = _resolve(str(path or ""), variables).lstrip("/")
    return f"{protocol}://{host_str}/{path_str}" if host_str else ""


def _parse_query(query: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for chunk in (query or "").split("&"):
        if not chunk:
            continue
        name, _, value = chunk.partition("=")
        if name:
            out[name] = value
    return out


def _fill_path(url: str, samples: dict[str, str], keep: str | None = None) -> str:
    """Substitute ``:name`` path segments with their samples.

    The segment being tested is rewritten to the ``{name}`` form that
    :func:`scanner.transport.mutate` understands for PATH inputs.
    """
    segments = []
    for segment in url.split("/"):
        match = _PATH_VAR.match(segment)
        if match is None:
            segments.append(segment)
            continue
        name = match.group(1)
        if name == keep:
            segments.append("{" + name + "}")
        else:
            segments.append(samples.get(name, "1"))
    return "/".join(segments)


def _body_inputs(  # type: ignore[no-untyped-def]
    result, request: dict, url: str, method: str, variables: dict[str, str]
) -> None:
    body = request.get("body")
    if not isinstance(body, dict):
        return
    mode = body.get("mode")

    if mode == "raw":
        raw = _resolve(str(body.get("raw") or ""), variables)
        try:
            parsed = json.loads(raw)
        except ValueError:
            return  # non-JSON raw body (XML, plain text) — no named fields to inject
        if not isinstance(parsed, dict):
            return
        samples = {k: _stringify(v) for k, v in parsed.items()}
        for name in samples:
            result.inputs.append(
                InjectableInput(
                    url=url,
                    method=method if method != "GET" else "POST",
                    location=InputLocation.JSON_POINTER,
                    name=name,
                    example_value=samples[name],
                    siblings={k: v for k, v in samples.items() if k != name},
                )
            )
        return

    if mode in {"urlencoded", "formdata"}:
        entries = body.get(mode) or []
        fields = {
            str(e["key"]): _resolve(str(e.get("value", "") or ""), variables)
            for e in entries
            if isinstance(e, dict) and e.get("key") and e.get("disabled") is not True
        }
        for name in fields:
            # A formdata entry of type "file" is an upload field, not a text field;
            # the file-upload check is the only thing that should probe it.
            entry_type = next(
                (
                    e.get("type")
                    for e in entries
                    if isinstance(e, dict) and str(e.get("key")) == name
                ),
                "text",
            )
            location = (
                InputLocation.FILE
                if mode == "formdata" and entry_type == "file"
                else InputLocation.BODY
            )
            result.inputs.append(
                InjectableInput(
                    url=url,
                    method=method if method != "GET" else "POST",
                    location=location,
                    name=name,
                    example_value=fields[name],
                    siblings={k: v for k, v in fields.items() if k != name},
                )
            )


def _stringify(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value
    return json.dumps(value)


def parse_postman(
    collection: str | dict,
    base_url: str | None = None,
    environment: dict | str | None = None,
) -> ImportResult:
    """Turn a Postman v2.1 collection into injectable inputs and endpoints."""
    doc = collection if isinstance(collection, dict) else load_collection(collection)
    if not isinstance(doc, dict) or "item" not in doc:
        return ImportResult()

    variables = _variables(doc, environment)
    if base_url:
        # An explicit --target wins over whatever the collection was exported with,
        # so a collection captured against production can be pointed at staging.
        for key in ("baseUrl", "base_url", "url", "host"):
            if key in variables:
                variables[key] = base_url.rstrip("/")

    requests: list[dict] = []
    _walk_items(doc.get("item"), requests)

    result = ImportResult()
    seen_endpoints: set[str] = set()
    seen_inputs: set[tuple[str, str, str, str]] = set()

    collection_auth = _auth_scheme(doc.get("auth"), "collection")
    if collection_auth is not None:
        result.auth_schemes.append(collection_auth)
    seen_operations: set[str] = set()

    for item in requests:
        request = item.get("request")
        if isinstance(request, str):  # shorthand: the whole request is just a URL
            request = {"method": "GET", "url": request}
        if not isinstance(request, dict):
            continue
        method = str(request.get("method") or "GET").upper()
        raw_url, query, path_vars = _url_parts(request, variables)
        if not raw_url or not urlsplit(raw_url).scheme:
            continue  # unresolved template or a relative URL we cannot place

        filled = _fill_path(raw_url, path_vars)
        endpoint = canonical_endpoint(filled)
        if endpoint not in seen_endpoints:
            seen_endpoints.add(endpoint)
            result.endpoints.append(filled)

        # A collection has no templated paths, so the operation's identity is the
        # concrete path — with the ids it was captured with. That is stable across
        # re-parses of the same collection, which is all the key has to be.
        op_path = urlsplit(filled).path or "/"
        request_auth = _auth_scheme(request.get("auth"), str(item.get("name") or op_path))
        if request_auth is not None and not any(
            s.name == request_auth.name for s in result.auth_schemes
        ):
            result.auth_schemes.append(request_auth)
        operation = Operation(
            method=method, path=op_path, url=filled,
            content_type=_declared_content_type(request),
            auth=(request_auth.name,) if request_auth else (
                (collection_auth.name,) if collection_auth else ()
            ),
            summary=str(item.get("name") or ""),
        )
        if operation.key not in seen_operations:
            seen_operations.add(operation.key)
            result.operations.append(operation)

        # Real collections repeat the same endpoint many times with different example
        # values, and InjectableInput identity deliberately excludes the value — so
        # dedup on the way in rather than accumulating thousands of duplicates.
        staged: list[InjectableInput] = []
        for name, value in query.items():
            staged.append(
                InjectableInput(
                    url=filled,
                    method=method,
                    location=InputLocation.QUERY,
                    name=name,
                    example_value=value,
                    siblings={k: v for k, v in query.items() if k != name},
                    operation=operation.key,
                )
            )
        for name, value in path_vars.items():
            staged.append(
                InjectableInput(
                    url=_fill_path(raw_url, path_vars, keep=name),
                    method=method,
                    location=InputLocation.PATH,
                    name=name,
                    example_value=value,
                    operation=operation.key,
                )
            )
        body_bucket = ImportResult()
        _body_inputs(body_bucket, request, filled, method, variables)
        staged.extend(
            replace(inp, operation=operation.key) for inp in body_bucket.inputs
        )

        for inp in staged:
            if inp.key in seen_inputs:
                continue
            seen_inputs.add(inp.key)
            result.inputs.append(inp)

        if len(result.inputs) >= _MAX_INPUTS:
            result.warnings.append(
                f"stopped after {_MAX_INPUTS} inputs — later requests in the "
                "collection were not expanded"
            )
            break
    result.count_inputs_per_operation()
    return result


# Postman auth blocks name a type and carry the credential inline. We read the type
# (so the operator is asked for the right thing) and deliberately leave the value:
# lifting a live token out of a collection would copy it into the scan record, the
# database and every report generated from it.
_POSTMAN_AUTH_TYPES = {
    "basic": "basic", "bearer": "bearer", "apikey": "apikey", "digest": "digest",
    "oauth2": "oauth2",
}


def _auth_scheme(raw: object, label: str) -> AuthScheme | None:
    if not isinstance(raw, dict):
        return None
    kind = str(raw.get("type") or "").lower()
    mapped = _POSTMAN_AUTH_TYPES.get(kind)
    if mapped is None:
        return None
    parameter = location = None
    if mapped == "apikey":
        entries = raw.get("apikey")
        fields = (
            {str(e.get("key")): e.get("value") for e in entries if isinstance(e, dict)}
            if isinstance(entries, list)
            else {}
        )
        parameter = str(fields.get("key") or "") or None
        location = str(fields.get("in") or "header").lower()
    return AuthScheme(
        name=f"{kind} ({label})", type=mapped, location=location, parameter=parameter,
        description="declared by the Postman collection",
    )


def _declared_content_type(request: dict) -> str | None:
    headers = request.get("header")
    if isinstance(headers, list):
        for h in headers:
            if isinstance(h, dict) and str(h.get("key") or "").lower() == "content-type":
                return str(h.get("value") or "") or None
    body = request.get("body")
    if isinstance(body, dict):
        mode = str(body.get("mode") or "")
        return {
            "raw": "application/json", "urlencoded": "application/x-www-form-urlencoded",
            "formdata": "multipart/form-data", "graphql": "application/json",
        }.get(mode)
    return None
