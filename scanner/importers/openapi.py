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
from dataclasses import replace
from urllib.parse import urljoin, urlsplit

from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint

from .model import AuthScheme, ImportResult, Operation

_METHODS = ("get", "post", "put", "patch", "delete")
_SAMPLE_BY_TYPE = {"integer": "1", "number": "1", "boolean": "true", "string": "test"}
_MAX_INPUTS = 2000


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
    result = ImportResult(auth_schemes=_auth_schemes(doc))
    if not base:
        result.warnings.append(
            "the document declares no server URL — set the target URL to the API's base URL"
        )
    # Security applied to every operation unless the operation overrides it.
    default_security = _security_names(doc.get("security"))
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
                p["name"]: _sample(_param_schema(doc, p))
                for p in params
                if p.get("in") == "path" and p.get("name")
            }
            concrete = base + _fill_path(path, path_samples)
            endpoint = canonical_endpoint(concrete)
            if method == "get" and endpoint not in seen_endpoints:
                seen_endpoints.add(endpoint)
                result.endpoints.append(concrete)

            operation = Operation(
                method=method.upper(),
                path=path,
                url=concrete,
                content_type=_request_content_type(op),
                auth=(
                    _security_names(op["security"])
                    if isinstance(op.get("security"), list)
                    else default_security
                ),
                deprecated=bool(op.get("deprecated")),
                tags=tuple(
                    str(t) for t in (op.get("tags") or []) if isinstance(t, (str, int))
                ),
                summary=str(op.get("summary") or op.get("operationId") or ""),
            )
            result.operations.append(operation)

            _add_param_inputs(
                result, doc, base, path, path_samples, params, method, operation.key
            )
            read_only = _add_body_inputs(
                result, doc, base, path, path_samples, op, method, operation.key
            )
            if read_only:
                result.operations[-1] = replace(
                    operation, read_only=tuple(read_only.items())
                )
            if len(result.inputs) >= _MAX_INPUTS:
                result.warnings.append(
                    f"stopped after {_MAX_INPUTS} inputs — later operations were not "
                    "expanded; narrow the endpoint selection to test them"
                )
                result.count_inputs_per_operation()
                return result
    result.count_inputs_per_operation()
    return result


# ----------------------------------------------------------------- security
#
# A spec says which authentication its endpoints expect; it should not carry the
# credentials themselves. Reading the scheme *declarations* lets the operator be
# asked for exactly the credential the API wants, instead of guessing at a login
# form that may not exist. Values are never read, only names, types and locations.

_HTTP_SCHEME_TYPES = {"basic": "basic", "bearer": "bearer", "digest": "digest"}


def _auth_schemes(doc: dict) -> list[AuthScheme]:
    """Every security scheme the document declares (OpenAPI 3 and Swagger 2)."""
    components = doc.get("components")
    blocks = components.get("securitySchemes") if isinstance(components, dict) else None
    if not isinstance(blocks, dict):
        blocks = doc.get("securityDefinitions")  # Swagger 2.0
    if not isinstance(blocks, dict):
        return []
    schemes: list[AuthScheme] = []
    for name, raw in blocks.items():
        if not isinstance(raw, dict):
            continue
        kind = str(raw.get("type") or "").lower()
        description = str(raw.get("description") or "")[:300]
        if kind == "apikey":
            schemes.append(AuthScheme(
                name=str(name), type="apikey",
                location=str(raw.get("in") or "header").lower(),
                parameter=str(raw.get("name") or ""), description=description,
            ))
        elif kind == "http":
            raw_scheme = str(raw.get("scheme") or "").lower()
            schemes.append(AuthScheme(
                name=str(name), type=_HTTP_SCHEME_TYPES.get(raw_scheme, "unknown"),
                description=description,
            ))
        elif kind == "basic":  # Swagger 2.0 spelling
            schemes.append(AuthScheme(name=str(name), type="basic", description=description))
        elif kind == "oauth2":
            token_url, scopes = _oauth_details(raw)
            schemes.append(AuthScheme(
                name=str(name), type="oauth2", token_url=token_url,
                scopes=scopes, description=description,
            ))
        elif kind == "openidconnect":
            schemes.append(AuthScheme(
                name=str(name), type="openidconnect",
                token_url=str(raw.get("openIdConnectUrl") or "") or None,
                description=description,
            ))
        else:
            schemes.append(AuthScheme(name=str(name), type="unknown", description=description))
    return schemes


def _oauth_details(raw: dict) -> tuple[str | None, tuple[str, ...]]:
    """The token endpoint and scopes of an oauth2 scheme, preferring the flow we can
    actually drive unattended (client credentials), then password, then any other."""
    flows = raw.get("flows")
    if isinstance(flows, dict):
        for key in ("clientCredentials", "password", "authorizationCode", "implicit"):
            flow = flows.get(key)
            if isinstance(flow, dict):
                scopes = flow.get("scopes")
                return (
                    str(flow.get("tokenUrl") or "") or None,
                    tuple(scopes) if isinstance(scopes, dict) else (),
                )
    # Swagger 2.0 puts the flow fields on the scheme itself.
    scopes = raw.get("scopes")
    return (
        str(raw.get("tokenUrl") or "") or None,
        tuple(scopes) if isinstance(scopes, dict) else (),
    )


def _security_names(security: object) -> tuple[str, ...]:
    """Scheme names from a ``security`` requirement list. The list is an OR of
    alternatives, each an AND of schemes; for telling the operator what an endpoint
    needs, the flat set of names is what matters."""
    if not isinstance(security, list):
        return ()
    names: list[str] = []
    for requirement in security:
        if isinstance(requirement, dict):
            for name in requirement:
                if name and name not in names:
                    names.append(str(name))
    return tuple(names)


def _request_content_type(op: dict) -> str | None:
    body = op.get("requestBody")
    content = body.get("content") if isinstance(body, dict) else None
    if not isinstance(content, dict) or not content:
        return None
    for ctype in content:
        if "json" in ctype:
            return ctype
    return next(iter(content))


def _add_param_inputs(  # type: ignore[no-untyped-def]
    result, doc, base, path, path_samples, params, method, operation
):
    for p in params:
        loc, name = p.get("in"), p.get("name")
        if not name:
            continue
        if loc == "query":
            result.inputs.append(InjectableInput(
                url=base + _fill_path(path, path_samples), method=method.upper(),
                location=InputLocation.QUERY, name=name,
                example_value=_sample(_param_schema(doc, p)), operation=operation,
            ))
        elif loc == "path":
            result.inputs.append(InjectableInput(
                url=base + _fill_path(path, path_samples, keep=name), method=method.upper(),
                location=InputLocation.PATH, name=name, example_value=path_samples.get(name, "1"),
                operation=operation,
            ))
        elif loc in {"header", "cookie"}:
            # A header or cookie the operation declares is an input the application
            # reads, so it is injectable like any other. Auth carriers are skipped:
            # overwriting the scan's own credential logs it out, and every request
            # after that tests the logged-out application.
            if _carries_credentials(str(name)):
                continue
            result.inputs.append(InjectableInput(
                url=base + _fill_path(path, path_samples), method=method.upper(),
                location=(
                    InputLocation.HEADER if loc == "header" else InputLocation.COOKIE
                ),
                name=str(name), example_value=_sample(_param_schema(doc, p)),
                operation=operation,
            ))
        elif loc == "body":  # Swagger 2.0 body parameter
            for pname, samples in _schema_fields(doc, p.get("schema")):
                result.inputs.append(
                    _json_input(base, path, path_samples, method, pname, samples, operation)
                )


def _pick_media(content: dict) -> tuple[str, dict] | None:
    """The request body we can build, preferring the one that exercises most of the
    schema. JSON keeps structure; form encodings flatten it; anything else we cannot
    construct faithfully."""
    for wanted in ("json", "x-www-form-urlencoded", "form-data"):
        for ctype, media in content.items():
            if wanted in ctype and isinstance(media, dict):
                return ctype, media
    return None


def _add_body_inputs(  # type: ignore[no-untyped-def]
    result, doc, base, path, path_samples, op, method, operation
) -> dict[str, str]:
    """Add this operation's body inputs. Returns its ``readOnly`` fields, which are
    not injectable inputs but are probed separately (a server that accepts one is
    writing a field its own contract forbids)."""
    body = op.get("requestBody")
    if not isinstance(body, dict):
        return {}
    content = body.get("content") or {}
    picked = _pick_media(content)
    if picked is None:
        if content:
            result.warnings.append(
                f"{method.upper()} {path}: body type {', '.join(sorted(content))} is not "
                "imported — JSON and form bodies are; XML and streaming bodies are not"
            )
        return {}
    ctype, media = picked
    schema = media.get("schema")
    if schema is None:
        return {}

    if "json" in ctype:
        for pname, samples in _schema_fields(doc, schema):
            result.inputs.append(
                _json_input(base, path, path_samples, method, pname, samples, operation)
            )
        return read_only_fields(doc, schema)

    # Form encodings have no nesting: a body is a flat set of named parts. Taking the
    # top-level properties is what a browser would send, and keeps the names the ones
    # the server actually reads.
    fields, files = _form_fields(doc, schema, media)
    url = base + _fill_path(path, path_samples)
    verb = method.upper() if method.upper() != "GET" else "POST"
    for name in fields:
        result.inputs.append(InjectableInput(
            url=url, method=verb, location=InputLocation.BODY, name=name,
            example_value=fields[name],
            siblings={k: v for k, v in fields.items() if k != name},
            operation=operation,
        ))
    for name in files:
        # A FILE input is what the file-upload check probes; it is the only check
        # that accepts one, so this costs nothing on other scans.
        result.inputs.append(InjectableInput(
            url=url, method=verb, location=InputLocation.FILE, name=name,
            example_value="scanner", siblings=dict(fields), operation=operation,
        ))
    return {}


def _form_fields(doc: dict, schema, media: dict) -> tuple[dict[str, str], list[str]]:  # type: ignore[no-untyped-def]
    """Top-level form parts, split into ordinary fields and file parts.

    A property is a file when its schema says ``format: binary``/``base64`` or the
    media type's ``encoding`` gives it a non-text content type — that is how OpenAPI
    describes an upload."""
    resolved, seen = _resolve(doc, schema)
    if not isinstance(resolved, dict):
        return {}, []
    resolved = _merged(doc, resolved, seen)
    props = resolved.get("properties")
    if not isinstance(props, dict):
        return {}, []
    encoding = media.get("encoding") if isinstance(media.get("encoding"), dict) else {}
    fields: dict[str, str] = {}
    files: list[str] = []
    for name, sub in props.items():
        sub_resolved, _ = _resolve(doc, sub, seen)
        sub_dict = sub_resolved if isinstance(sub_resolved, dict) else {}
        declared = (encoding.get(name) or {}).get("contentType", "")
        if sub_dict.get("format") in {"binary", "base64"} or (
            declared and not declared.startswith("text/") and "json" not in declared
        ):
            files.append(str(name))
        else:
            fields[str(name)] = _sample(sub_dict)
    return fields, files


def _json_input(base, path, path_samples, method, name, samples, operation=""):  # type: ignore[no-untyped-def]
    return InjectableInput(
        url=base + _fill_path(path, path_samples),
        method=(method.upper() if method.upper() != "GET" else "POST"),
        location=InputLocation.JSON_POINTER, name=name,
        example_value=samples.get(name, "test"),
        siblings={k: v for k, v in samples.items() if k != name},
        operation=operation,
    )


#: How deep into a nested body schema to descend. Real specs nest three or four
#: levels; past that the fields are rarely interesting and the input count explodes.
_MAX_SCHEMA_DEPTH = 5


#: Header/cookie names that carry the scan's own session. Injecting into one
#: replaces the credential with a payload, which logs the scanner out mid-scan — the
#: SessionKeeper then reports a lost session for what is really self-inflicted.
_CREDENTIAL_PARAMS = (
    "authorization", "cookie", "proxy-authorization", "x-api-key", "api-key",
    "apikey", "x-auth-token", "x-access-token", "x-csrf-token", "x-xsrf-token",
    "session", "sessionid", "jsessionid", "phpsessid",
)


def _carries_credentials(name: str) -> bool:
    lowered = name.strip().lower()
    return lowered in _CREDENTIAL_PARAMS or lowered.endswith(("-token", "_token"))


def _param_schema(doc: dict, param: dict) -> dict:
    """A parameter's schema with any ``$ref`` followed. Swagger 2 puts the type on the
    parameter itself, so that is the fallback."""
    resolved, _ = _resolve(doc, param.get("schema") or param)
    return resolved if isinstance(resolved, dict) else {}


def read_only_fields(doc: dict, schema) -> dict[str, str]:  # type: ignore[no-untyped-def]
    """Pointers the document marks ``readOnly``, each with a type-appropriate value."""
    pointers: dict[str, str] = {}
    _flatten(doc, schema, prefix="", depth=0, seen=frozenset(), read_only=pointers)
    return dict(sorted(pointers.items()))


def _schema_fields(doc, schema) -> list[tuple[str, dict[str, str]]]:
    """Flatten a body schema to ``(field_pointer, {every_field: sample})``.

    The pointer is the field's path through the object — ``/user/address/city`` —
    because that is what ``InputLocation.JSON_POINTER`` means and what the transport
    layer substitutes into. Flattening to top-level names only, as this did before,
    meant a body of ``{"user": {"email": …}}`` offered nothing to inject into: the
    scanner saw one field called ``user`` whose value was a sample string, and every
    nested field — which is where the IDs and the injectable strings live — was
    invisible.

    The returned sample map is the *whole* minimal body, so a probe can send the
    object complete and change one leaf, which is the only way a validating API
    processes the request at all.
    """
    samples = _flatten(doc, schema, prefix="", depth=0, seen=frozenset())
    return [(name, samples) for name in samples]


def _flatten(
    doc: dict, schema, prefix: str, depth: int, seen: frozenset,  # type: ignore[no-untyped-def]
    read_only: dict[str, str] | None = None,
) -> dict[str, str]:
    """Every scalar leaf of ``schema``, keyed by JSON pointer, with a sample value.

    ``read_only``, when given, collects the pointers of properties the document marks
    ``readOnly: true``. OpenAPI says such a property may appear in a *response* and
    must not be sent in a request — so a server that accepts one and applies it is
    letting clients write fields its own contract says they cannot (OWASP API3). They
    are deliberately excluded from the returned samples for the same reason: sending
    them in the ordinary body would make every probe technically invalid.
    """
    if depth > _MAX_SCHEMA_DEPTH:
        return {}
    resolved, seen = _resolve(doc, schema, seen)
    if not isinstance(resolved, dict):
        return {}
    schema = resolved
    schema = _merged(doc, schema, seen)

    kind = schema.get("type")
    props = schema.get("properties")
    if isinstance(props, dict) and props:
        out: dict[str, str] = {}
        for name, sub in props.items():
            pointer = f"{prefix}/{name}"
            child, _ = _resolve(doc, sub, seen)
            if isinstance(child, dict) and child.get("readOnly") is True:
                if read_only is not None:
                    # Keep a value of the declared type: a server that rejects the
                    # *type* would refuse the probe for a reason that says nothing
                    # about whether it enforces the field's read-only-ness.
                    read_only[pointer] = _sample(child)
                continue
            out.update(_flatten(doc, sub, pointer, depth + 1, seen, read_only))
        return out
    if kind == "array" or "items" in schema:
        # One element is the minimum a validator accepts for a non-empty array, and
        # is enough to reach whatever the element schema describes.
        return _flatten(doc, schema.get("items"), f"{prefix}/0", depth + 1, seen, read_only)
    if not prefix:
        return {}  # a scalar body with no field to name
    return {prefix: _sample(schema)}


def _merged(doc: dict, schema: dict, seen: frozenset) -> dict:
    """Collapse ``allOf`` / ``oneOf`` / ``anyOf`` into one object schema.

    ``allOf`` is a conjunction, so every branch's properties are merged — missing one
    means omitting a required field and getting the body rejected. ``oneOf``/``anyOf``
    are alternatives; the first branch is taken, because sending a union of mutually
    exclusive shapes is rejected by definition.
    """
    for key in ("allOf", "oneOf", "anyOf"):
        branches = schema.get(key)
        if not isinstance(branches, list) or not branches:
            continue
        chosen = branches if key == "allOf" else branches[:1]
        merged = {k: v for k, v in schema.items() if k not in {"allOf", "oneOf", "anyOf"}}
        props = dict(merged.get("properties") or {})
        for branch in chosen:
            resolved, _ = _resolve(doc, branch, seen)
            if not isinstance(resolved, dict):
                continue  # unresolvable or cyclic branch contributes nothing
            resolved = _merged(doc, resolved, seen)
            props.update(resolved.get("properties") or {})
            for inherit in ("type", "items"):
                if inherit not in merged and inherit in resolved:
                    merged[inherit] = resolved[inherit]
        if props:
            merged["properties"] = props
        return merged
    return schema


def _resolve(doc, schema, seen: frozenset = frozenset()):  # type: ignore[no-untyped-def]
    """Follow a local ``$ref``. ``seen`` guards the self-referential schemas real
    specs are full of (a Comment with replies of Comments) — without it, resolving
    recurses until the stack ends and takes the whole import with it."""
    if isinstance(schema, dict) and "$ref" in schema:
        ref = schema["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/") or ref in seen:
            # Unresolvable, external, or the second visit to a self-referential
            # schema. None means "unknown shape", which callers drop — emitting a
            # scalar sample for a field that is really an object would make the whole
            # body invalid and every payload in it untestable.
            return None, seen
        node = doc
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                return None, seen
        return node, seen | {ref}
    return schema, seen


# A value the API will actually accept, per ``format``. This is the difference
# between testing the handler and testing the validator: an endpoint whose `id` is a
# uuid rejects "test" with 422 before any application code runs, and every payload
# sent afterwards is graded against the validator's error. A scan like that finds
# nothing and reports clean, which is the worst output a scanner can produce.
_SAMPLE_BY_FORMAT = {
    "uuid": "3f2504e0-4f89-41d3-9a0c-0305e82c3301",
    "email": "scanner@example.com",
    "idn-email": "scanner@example.com",
    "hostname": "example.com",
    "idn-hostname": "example.com",
    "ipv4": "192.0.2.1",
    "ipv6": "2001:db8::1",
    "uri": "https://example.com/resource",
    "uri-reference": "/resource",
    "url": "https://example.com/resource",
    "date": "2024-01-15",
    "date-time": "2024-01-15T10:30:00Z",
    "time": "10:30:00",
    "duration": "P1D",
    "password": "Passw0rd!23",
    "byte": "c2Nhbm5lcg==",
    "binary": "scanner",
    "int32": "1",
    "int64": "1",
    "float": "1.0",
    "double": "1.0",
    "decimal": "1.0",
}


def _numeric_sample(schema: dict) -> str | None:
    """A number inside the schema's declared bounds, or None if unbounded.

    ``minimum``/``maximum`` are constraints the validator enforces; sending 1 to an
    endpoint whose field must be >= 1000 is rejected before the handler sees it.
    """
    low, high = schema.get("minimum"), schema.get("maximum")
    if low is None and high is None:
        low, high = schema.get("exclusiveMinimum"), schema.get("exclusiveMaximum")
        if isinstance(low, (int, float)) and not isinstance(low, bool):
            low = low + 1
        if isinstance(high, (int, float)) and not isinstance(high, bool):
            high = high - 1
    candidates = [v for v in (low, high) if isinstance(v, (int, float)) and not isinstance(v, bool)]
    if not candidates:
        return None
    value = candidates[0]
    if schema.get("type") == "integer":
        return str(int(value))
    return str(value)


def _string_sample(schema: dict) -> str:
    """A string that satisfies the schema's length bounds where it can.

    ``pattern`` is deliberately not solved — generating a string for an arbitrary
    regex is its own problem, and guessing wrong looks identical to guessing right
    until the request is rejected. The baseline pass reports the rejection instead.
    """
    base = "test"
    minimum = schema.get("minLength")
    maximum = schema.get("maxLength")
    if isinstance(minimum, int) and minimum > len(base):
        base = (base * (minimum // len(base) + 1))[:minimum]
    if isinstance(maximum, int) and 0 < maximum < len(base):
        base = base[:maximum]
    return base


def _sample(schema) -> str:
    """One value for a scalar schema, preferring what the document itself says.

    Order matters: the spec's own ``example`` is ground truth (its author knows what
    the endpoint accepts), then an enum member (anything else is rejected by
    definition), then the format, then the declared bounds, then the type.
    """
    if not isinstance(schema, dict):
        return "1"
    if schema.get("example") is not None:
        return _scalar(schema["example"])
    examples = schema.get("examples")
    if isinstance(examples, list) and examples:
        return _scalar(examples[0])
    if schema.get("default") is not None:
        return _scalar(schema["default"])
    if schema.get("enum"):
        return _scalar(schema["enum"][0])
    fmt = schema.get("format")
    if isinstance(fmt, str) and fmt in _SAMPLE_BY_FORMAT:
        return _SAMPLE_BY_FORMAT[fmt]
    kind = schema.get("type")
    if kind in {"integer", "number"}:
        bounded = _numeric_sample(schema)
        if bounded is not None:
            return bounded
    if kind == "string" or kind is None:
        if kind == "string":
            return _string_sample(schema)
    return _SAMPLE_BY_TYPE.get(kind or "string", "test")


def _scalar(value) -> str:  # type: ignore[no-untyped-def]
    """A spec-supplied example as a form/query value. Lists and objects are JSON —
    ``str()`` on a dict yields Python repr with single quotes, which no API accepts."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, dict)):
        return json.dumps(value)
    return str(value)


def _fill_path(path: str, samples: dict[str, str], keep: str | None = None) -> str:
    out = path
    for name, sample in samples.items():
        if name != keep:
            out = out.replace("{" + name + "}", sample)
    return out


def _expand_server(server: dict) -> str:
    """A server URL with its declared variables substituted.

    ``https://{region}.api.example.com/{version}`` is not a URL until ``region`` and
    ``version`` are filled from the document's own defaults; left templated, every
    request built from it is unsendable.
    """
    url = str(server.get("url") or "")
    variables = server.get("variables")
    if not isinstance(variables, dict):
        return url
    for name, spec in variables.items():
        if not isinstance(spec, dict):
            continue
        value = spec.get("default")
        if value is None:
            enum = spec.get("enum")
            value = enum[0] if isinstance(enum, list) and enum else None
        if value is not None:
            url = url.replace("{" + str(name) + "}", str(value))
    return url


def _choose_server(servers: list, override: str | None) -> dict | None:
    """The declared server to build URLs from.

    When several are listed — production, staging, a regional pair — prefer the one
    whose host matches the URL the operator gave us. Picking the first unconditionally
    is how a scan authorised for staging ends up aimed at the production host in the
    document.
    """
    candidates = [s for s in servers if isinstance(s, dict)]
    if not candidates:
        return None
    if override:
        target = (urlsplit(override).hostname or "").lower()
        for server in candidates:
            if (urlsplit(_expand_server(server)).hostname or "").lower() == target:
                return server
    return candidates[0]


def _base_url(doc: dict, override: str | None) -> str:
    servers = doc.get("servers")
    if isinstance(servers, list) and servers:
        server = _choose_server(servers, override)
        url = _expand_server(server) if server else ""
        if urlsplit(url).scheme:
            return url.rstrip("/")
        if override and url:
            return urljoin(override.rstrip("/") + "/", url.lstrip("/")).rstrip("/")
    host = doc.get("host")
    if host:
        scheme = (doc.get("schemes") or ["https"])[0]
        return f"{scheme}://{host}{doc.get('basePath', '') or ''}".rstrip("/")
    return (override or "").rstrip("/")
