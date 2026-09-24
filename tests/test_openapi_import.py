"""OpenAPI 3.x / Swagger 2.0 import → injectable inputs + endpoints."""

from __future__ import annotations

import json

from scanner.importers import parse_openapi
from scanner.inputs import InputLocation
from scanner.transport import mutate

OPENAPI_3 = {
    "openapi": "3.0.0",
    "servers": [{"url": "https://api.example.com/v1"}],
    "paths": {
        "/users": {
            "get": {
                "parameters": [
                    {"name": "search", "in": "query", "schema": {"type": "string"}},
                    {"name": "page", "in": "query", "schema": {"type": "integer"}},
                ]
            },
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/NewUser"}
                        }
                    }
                }
            },
        },
        "/users/{id}": {
            "get": {
                "parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}]
            }
        },
    },
    "components": {
        "schemas": {
            "NewUser": {
                "type": "object",
                "properties": {
                    "username": {"type": "string"},
                    "role": {"type": "string", "enum": ["user", "admin"]},
                },
            }
        }
    },
}

SWAGGER_2 = {
    "swagger": "2.0",
    "host": "legacy.example.com",
    "basePath": "/api",
    "schemes": ["https"],
    "paths": {
        "/items/{itemId}": {
            "get": {"parameters": [{"name": "itemId", "in": "path", "type": "string"}]},
            "post": {
                "parameters": [
                    {"name": "body", "in": "body", "schema": {
                        "type": "object", "properties": {"title": {"type": "string"}}}},
                ]
            },
        }
    },
}


def _by(inputs, loc, name):
    return next((i for i in inputs if i.location == loc and i.name == name), None)


def test_openapi3_query_path_and_body_inputs() -> None:
    r = parse_openapi(OPENAPI_3)
    q = _by(r.inputs, InputLocation.QUERY, "search")
    assert q is not None and q.url == "https://api.example.com/v1/users"

    path = _by(r.inputs, InputLocation.PATH, "id")
    assert path is not None and path.url.endswith("/users/{id}")  # placeholder kept

    # Body fields are named by JSON pointer, so a nested schema can be reached and
    # the probe can rebuild the body in the shape the API validates against.
    body = _by(r.inputs, InputLocation.JSON_POINTER, "/username")
    assert body is not None and body.method == "POST"
    assert "/role" in body.siblings  # other body fields carried as context

    # The GET /users endpoint is exposed for the passive/site passes.
    assert "https://api.example.com/v1/users" in r.endpoints


def test_path_input_mutates_into_url() -> None:
    r = parse_openapi(OPENAPI_3)
    path = _by(r.inputs, InputLocation.PATH, "id")
    probe = mutate(path, "1 OR 1=1")
    assert probe.url == "https://api.example.com/v1/users/1%20OR%201%3D1"


def test_json_body_input_mutates_to_json() -> None:
    """A pointer-named input must rebuild the real body shape: ``/username`` becomes
    the key ``username``, not a literal ``"/username"`` key no API would accept."""
    r = parse_openapi(OPENAPI_3)
    body = _by(r.inputs, InputLocation.JSON_POINTER, "/username")
    probe = mutate(body, '"><svg>')
    payload = json.loads(probe.content)
    assert payload["username"] == '"><svg>'
    assert "/username" not in payload
    assert probe.headers["Content-Type"] == "application/json"


def test_swagger2_base_url_and_body() -> None:
    r = parse_openapi(SWAGGER_2)
    path = _by(r.inputs, InputLocation.PATH, "itemId")
    assert path is not None and path.url.startswith("https://legacy.example.com/api/items/")
    body = _by(r.inputs, InputLocation.JSON_POINTER, "/title")
    assert body is not None


def test_relative_server_uses_base_override() -> None:
    spec = {"openapi": "3.0.0", "servers": [{"url": "/v2"}],
            "paths": {"/ping": {"get": {"parameters": [
                {"name": "q", "in": "query", "schema": {"type": "string"}}]}}}}
    r = parse_openapi(spec, base_url="https://host.example.com")
    q = _by(r.inputs, InputLocation.QUERY, "q")
    assert q is not None and q.url == "https://host.example.com/v2/ping"


def test_yaml_spec_parses() -> None:
    yaml_text = (
        "openapi: 3.0.0\n"
        "servers:\n  - url: https://y.example.com\n"
        "paths:\n"
        "  /search:\n"
        "    get:\n"
        "      parameters:\n"
        "        - name: term\n          in: query\n          schema:\n            type: string\n"
    )
    r = parse_openapi(yaml_text)
    assert _by(r.inputs, InputLocation.QUERY, "term") is not None
