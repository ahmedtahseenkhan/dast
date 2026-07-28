"""Postman collection and HAR importers.

These files come from customers, not from us, so the tests use the shapes real
exports actually take — nested folders, both URL representations, disabled entries,
unresolved templating, and a HAR full of the noise a browser records.
"""

from __future__ import annotations

import json

from scanner.importers import parse_har, parse_openapi, parse_postman
from scanner.inputs import InputLocation

# --------------------------------------------------------------------- Postman

COLLECTION = {
    "info": {"name": "Demo", "schema": "…/v2.1.0/collection.json"},
    "variable": [{"key": "baseUrl", "value": "https://api.example.com"}],
    "item": [
        {
            "name": "Users",  # a folder
            "item": [
                {
                    "name": "list users",
                    "request": {
                        "method": "GET",
                        "url": {
                            "raw": "{{baseUrl}}/users?role=admin&page=1",
                            "host": ["{{baseUrl}}"],
                            "path": ["users"],
                            "query": [
                                {"key": "role", "value": "admin"},
                                {"key": "page", "value": "1"},
                                {"key": "debug", "value": "1", "disabled": True},
                            ],
                        },
                    },
                },
                {
                    "name": "get user",
                    "request": {
                        "method": "GET",
                        "url": {
                            "raw": "{{baseUrl}}/users/:id",
                            "host": ["{{baseUrl}}"],
                            "path": ["users", ":id"],
                            "variable": [{"key": "id", "value": "42"}],
                        },
                    },
                },
            ],
        },
        {
            "name": "create user",
            "request": {
                "method": "POST",
                "header": [{"key": "Content-Type", "value": "application/json"}],
                "url": "{{baseUrl}}/users",
                "body": {
                    "mode": "raw",
                    "raw": '{"name": "alice", "age": 30, "admin": false}',
                    "options": {"raw": {"language": "json"}},
                },
            },
        },
        {
            "name": "login",
            "request": {
                "method": "POST",
                "url": "{{baseUrl}}/login",
                "body": {
                    "mode": "urlencoded",
                    "urlencoded": [
                        {"key": "user", "value": "admin"},
                        {"key": "pass", "value": "hunter2"},
                    ],
                },
            },
        },
    ],
}


def _by_name(result, location=None):  # type: ignore[no-untyped-def]
    return {
        i.name: i for i in result.inputs if location is None or i.location == location
    }


def test_nested_folders_are_flattened() -> None:
    """Requests live at arbitrary folder depth; missing the tree means missing most
    of the collection."""
    result = parse_postman(COLLECTION)
    assert any("/users/42" in e or "/users" in e for e in result.endpoints)
    assert len(result.endpoints) >= 3


def test_collection_variables_are_resolved() -> None:
    result = parse_postman(COLLECTION)
    assert all(e.startswith("https://api.example.com") for e in result.endpoints), (
        result.endpoints
    )
    assert not any("{{" in e for e in result.endpoints)


def test_query_parameters_become_inputs_with_siblings() -> None:
    result = parse_postman(COLLECTION)
    query = _by_name(result, InputLocation.QUERY)
    assert "role" in query and "page" in query
    # Siblings carry the rest of the form so the target actually handles the request.
    assert query["role"].siblings.get("page") == "1"


def test_disabled_query_parameters_are_skipped() -> None:
    """Postman keeps disabled params in the export; they are not sent."""
    assert "debug" not in _by_name(parse_postman(COLLECTION), InputLocation.QUERY)


def test_path_variables_become_path_inputs() -> None:
    result = parse_postman(COLLECTION)
    path = _by_name(result, InputLocation.PATH)
    assert "id" in path
    # The tested segment is rewritten to the {name} form mutate() understands.
    assert "{id}" in path["id"].url
    assert path["id"].example_value == "42"


def test_json_body_fields_become_json_pointer_inputs() -> None:
    result = parse_postman(COLLECTION)
    body = _by_name(result, InputLocation.JSON_POINTER)
    assert set(body) == {"name", "age", "admin"}
    assert body["age"].example_value == "30"
    assert body["admin"].example_value == "false"  # bool stringified, not "False"
    assert body["name"].siblings.get("age") == "30"


def test_urlencoded_body_fields_become_body_inputs() -> None:
    body = _by_name(parse_postman(COLLECTION), InputLocation.BODY)
    assert set(body) >= {"user", "pass"}
    assert body["user"].method == "POST"


def test_formdata_file_entries_are_file_inputs() -> None:
    """A file part is an upload field — only the file-upload check should probe it,
    and injecting SQLi into a filename field is noise."""
    collection = {
        "item": [
            {
                "request": {
                    "method": "POST",
                    "url": "https://api.example.com/upload",
                    "body": {
                        "mode": "formdata",
                        "formdata": [
                            {"key": "avatar", "type": "file", "src": "/tmp/a.png"},
                            {"key": "caption", "type": "text", "value": "hi"},
                        ],
                    },
                }
            }
        ]
    }
    result = parse_postman(collection)
    by_name = {i.name: i for i in result.inputs}
    assert by_name["avatar"].location == InputLocation.FILE
    assert by_name["caption"].location == InputLocation.BODY


def test_base_url_override_repoints_the_collection() -> None:
    """A collection exported against production must be runnable against staging."""
    result = parse_postman(COLLECTION, base_url="https://staging.example.com")
    assert all(e.startswith("https://staging.example.com") for e in result.endpoints)


def test_environment_values_win_over_collection_values() -> None:
    env = {"values": [{"key": "baseUrl", "value": "https://env.example.com"}]}
    result = parse_postman(COLLECTION, environment=env)
    assert all(e.startswith("https://env.example.com") for e in result.endpoints)


def test_unresolved_template_is_dropped_not_silently_blanked() -> None:
    """Blanking {{host}} yields a plausible-looking but wrong URL; better to skip."""
    collection = {"item": [{"request": {"method": "GET", "url": "{{unknown}}/x?a=1"}}]}
    assert parse_postman(collection).inputs == []


def test_plain_string_url_shorthand_is_supported() -> None:
    collection = {"item": [{"request": "https://api.example.com/ping?x=1"}]}
    result = parse_postman(collection)
    assert result.endpoints == ["https://api.example.com/ping"]
    assert _by_name(result, InputLocation.QUERY).keys() == {"x"}


def test_repeated_requests_deduplicate() -> None:
    """Real collections hit the same endpoint many times with different values;
    identity excludes the value, so these are one input."""
    item = {
        "request": {
            "method": "GET",
            "url": {
                "raw": "https://api.example.com/s",
                "query": [{"key": "q", "value": "a"}],
            },
        }
    }
    other = json.loads(json.dumps(item))
    other["request"]["url"]["query"][0]["value"] = "b"
    result = parse_postman({"item": [item, other]})
    assert len([i for i in result.inputs if i.name == "q"]) == 1


def test_garbage_input_returns_empty_rather_than_raising() -> None:
    assert parse_postman("not json").inputs == []
    assert parse_postman({}).inputs == []
    assert parse_postman('{"no":"item key"}').inputs == []


def test_postman_output_matches_the_openapi_importer_contract() -> None:
    """Both feed create_scan(imported_inputs=…, imported_endpoints=…) — if the shapes
    diverge, one of them silently stops working downstream."""
    spec = {
        "servers": [{"url": "https://api.example.com"}],
        "paths": {"/users": {"get": {"parameters": [{"in": "query", "name": "role"}]}}},
    }
    from_spec = parse_openapi(spec)
    from_collection = parse_postman(COLLECTION)
    assert type(from_spec) is type(from_collection)
    assert type(from_spec.inputs[0]) is type(from_collection.inputs[0])


# ------------------------------------------------------------------------- HAR


def _har(*entries) -> dict:  # type: ignore[no-untyped-def]
    return {"log": {"version": "1.2", "entries": list(entries)}}


def _entry(url, method="GET", mime="application/json", query=None, post=None, **over):  # type: ignore[no-untyped-def]
    request = {"method": method, "url": url, "queryString": query or []}
    if post is not None:
        request["postData"] = post
    entry = {"request": request, "response": {"status": 200, "content": {"mimeType": mime}}}
    entry.update(over)
    return entry


def test_har_extracts_query_and_json_body() -> None:
    har = _har(
        _entry(
            "https://app.example.com/api/search?q=hello",
            query=[{"name": "q", "value": "hello"}],
        ),
        _entry(
            "https://app.example.com/api/users",
            method="POST",
            post={"mimeType": "application/json", "text": '{"name":"bob","age":7}'},
        ),
    )
    result = parse_har(har)
    by_name = {i.name: i for i in result.inputs}
    assert by_name["q"].location == InputLocation.QUERY
    assert by_name["name"].location == InputLocation.JSON_POINTER
    assert by_name["age"].example_value == "7"


def test_har_drops_static_subresources() -> None:
    """A recorded page load is mostly images and bundles. Importing them buries the
    requests that matter and wastes the scan budget."""
    har = _har(
        _entry("https://app.example.com/logo.png", mime="image/png"),
        _entry("https://app.example.com/app.css", mime="text/css"),
        _entry("https://app.example.com/bundle.js", mime="application/javascript"),
        _entry("https://app.example.com/f.woff2", mime="font/woff2"),
        _entry("https://app.example.com/api/me", mime="application/json"),
    )
    result = parse_har(har)
    assert result.endpoints == ["https://app.example.com/api/me"]


def test_har_falls_back_to_extension_when_mime_is_missing() -> None:
    har = _har(
        _entry("https://app.example.com/a.js", mime=""),
        _entry("https://app.example.com/api/x", mime=""),
    )
    assert parse_har(har).endpoints == ["https://app.example.com/api/x"]


def test_har_drops_analytics_hosts() -> None:
    har = _har(
        _entry("https://www.google-analytics.com/collect?v=1"),
        _entry("https://app.example.com/api/me"),
    )
    assert parse_har(har).endpoints == ["https://app.example.com/api/me"]


def test_har_restricts_to_the_target_host() -> None:
    """A capture of a logged-in session is full of third-party hosts we have no
    authorization to touch; they must not reach the scan configuration at all."""
    har = _har(
        _entry("https://app.example.com/api/me"),
        _entry("https://cdn.othersite.net/api/track?x=1"),
    )
    result = parse_har(har, base_url="https://app.example.com/")
    assert result.endpoints == ["https://app.example.com/api/me"]


def test_har_collapses_repeated_shapes() -> None:
    """The same endpoint recorded 200 times is one thing to test."""
    har = _har(
        *[
            _entry(
                f"https://app.example.com/api/item?id={n}",
                query=[{"name": "id", "value": str(n)}],
            )
            for n in range(200)
        ]
    )
    result = parse_har(har)
    assert len(result.endpoints) == 1
    assert len([i for i in result.inputs if i.name == "id"]) == 1


def test_har_distinguishes_different_shapes_on_one_endpoint() -> None:
    """Same path, different parameter sets — genuinely different surface."""
    har = _har(
        _entry("https://app.example.com/api/s?q=1", query=[{"name": "q", "value": "1"}]),
        _entry(
            "https://app.example.com/api/s?q=1&sort=asc",
            query=[{"name": "q", "value": "1"}, {"name": "sort", "value": "asc"}],
        ),
    )
    names = {i.name for i in parse_har(har).inputs}
    assert names == {"q", "sort"}


def test_har_reads_urlencoded_post_params() -> None:
    har = _har(
        _entry(
            "https://app.example.com/login",
            method="POST",
            post={
                "mimeType": "application/x-www-form-urlencoded",
                "params": [
                    {"name": "user", "value": "admin"},
                    {"name": "pass", "value": "s3cret"},
                ],
            },
        )
    )
    by_name = {i.name: i for i in parse_har(har).inputs}
    assert by_name["user"].location == InputLocation.BODY


def test_har_never_extracts_headers_or_cookies() -> None:
    """A HAR of an authenticated session carries live session material. Turning it
    into inputs would copy those secrets into the scan record, the database, and
    every report generated from it."""
    har = _har(
        {
            "request": {
                "method": "GET",
                "url": "https://app.example.com/api/me",
                "queryString": [],
                "headers": [
                    {"name": "Authorization", "value": "Bearer REALTOKEN123"},
                    {"name": "Cookie", "value": "SESSION=abcdef"},
                ],
                "cookies": [{"name": "SESSION", "value": "abcdef"}],
            },
            "response": {"status": 200, "content": {"mimeType": "application/json"}},
        }
    )
    result = parse_har(har)
    blob = json.dumps(
        [
            {
                "n": i.name,
                "v": i.example_value,
                "l": str(i.location),
                "s": i.siblings,
                "u": i.url,
            }
            for i in result.inputs
        ]
    )
    assert "REALTOKEN123" not in blob
    assert "abcdef" not in blob
    assert not any(
        i.location in (InputLocation.HEADER, InputLocation.COOKIE) for i in result.inputs
    )


def test_har_garbage_returns_empty_rather_than_raising() -> None:
    assert parse_har("not json").inputs == []
    assert parse_har({}).inputs == []
    assert parse_har({"log": {}}).inputs == []


# ----------------------------------------------------------------- CLI wiring


def _opts(**over):  # type: ignore[no-untyped-def]
    import argparse

    base = dict(
        openapi=None, postman=None, postman_env=None, har=None,
        target="https://api.example.com", quiet=True,
    )
    base.update(over)
    return argparse.Namespace(**base)


def test_cli_imports_a_postman_collection(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from cli.main import _import_surface

    path = tmp_path / "c.json"
    path.write_text(json.dumps(COLLECTION), encoding="utf-8")
    inputs, endpoints = _import_surface(_opts(postman=str(path)), "postman")
    assert inputs and endpoints


def test_cli_imports_a_har(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from cli.main import _import_surface

    har = _har(
        _entry(
            "https://api.example.com/api/s?q=1", query=[{"name": "q", "value": "1"}]
        )
    )
    path = tmp_path / "c.har"
    path.write_text(json.dumps(har), encoding="utf-8")
    inputs, _ = _import_surface(_opts(har=str(path)), "har")
    assert [i.name for i in inputs] == ["q"]


def test_cli_reports_an_unreadable_file_rather_than_crashing() -> None:
    from cli.main import _import_surface

    assert _import_surface(_opts(postman="/nonexistent/x.json"), "postman") is None


def test_cli_reports_a_collection_with_no_inputs(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """Silently scanning nothing looks like a clean result — fail loudly instead."""
    from cli.main import _import_surface

    path = tmp_path / "empty.json"
    path.write_text('{"item": []}', encoding="utf-8")
    assert _import_surface(_opts(postman=str(path)), "postman") is None
