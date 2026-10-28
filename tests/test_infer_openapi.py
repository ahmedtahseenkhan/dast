"""OpenAPI inferred from a HAR capture: routes, types, required fields, auth kinds —
and nothing secret or personal carried over from the recording."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from cli.main import main as cli_main
from scanner.importers.infer import infer_openapi, template_path, to_yaml
from scanner.importers.openapi import parse_openapi

API = "https://api.shop.test"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSIsImV4cCI6OTk5fQ.c2lnbmF0dXJlc2lnbmF0dXJl"


def _e(method, url, *, status=200, mime="application/json", resp=None, headers=(),
       post=None, qs=None) -> dict:  # type: ignore[no-untyped-def]
    req: dict = {"method": method, "url": url,
                 "headers": [{"name": k, "value": v} for k, v in headers]}
    if qs is not None:
        req["queryString"] = [{"name": k, "value": v} for k, v in qs]
    if post is not None:
        req["postData"] = post
    content: dict = {"mimeType": mime}
    if resp is not None:
        content["text"] = json.dumps(resp)
    return {"request": req, "response": {"status": status, "content": content}}


def _json_post(url, body, **kw) -> dict:  # type: ignore[no-untyped-def]
    return _e("POST", url, post={"mimeType": "application/json", "text": json.dumps(body)}, **kw)


def _har(*entries: dict) -> str:
    return json.dumps({"log": {"version": "1.2", "entries": list(entries)}})


def _shop() -> str:
    return _har(
        _e("GET", f"{API}/", mime="text/html"),
        _e("GET", f"{API}/static/app.js", mime="application/javascript"),
        _e("GET", "https://www.google-analytics.com/collect?v=1", mime="image/gif"),
        _e("OPTIONS", f"{API}/api/orders", status=204, mime=""),
        _e("GET", f"{API}/api/products?page=1&sort=asc", qs=[("page", "1"), ("sort", "asc")],
           resp={"items": [{"id": 41}], "total": 2}),
        _e("GET", f"{API}/api/products?page=2&sort=desc", qs=[("page", "2"), ("sort", "desc")],
           resp={"items": [], "total": 2}),
        _e("GET", f"{API}/api/products/41", resp={"id": 41, "price": 9.5, "discount": None}),
        _e("GET", f"{API}/api/products/97", resp={"id": 97, "price": 7, "discount": 1}),
        _e("GET", f"{API}/api/products/12345", status=404, resp={"error": "not found"}),
        _json_post(f"{API}/api/orders",
                   {"productId": 41, "qty": 2, "email": "real.person@gmail.com",
                    "coupon": "SAVE10"},
                   status=201, headers=[("Authorization", f"Bearer {JWT}")]),
        _json_post(f"{API}/api/orders",
                   {"productId": 97, "qty": 1, "email": "other@corp.example"},
                   status=201, headers=[("Authorization", f"Bearer {JWT}")]),
        _e("GET", f"{API}/api/search?q=blue+shoes&api_key=AbCdEf0123456789XyZaBcDeFgH",
           qs=[("q", "blue shoes"), ("api_key", "AbCdEf0123456789XyZaBcDeFgH")],
           headers=[("Cookie", "sid=abc123secretvalue")], resp={"hits": []}),
        _e("POST", f"{API}/login", status=302, mime="text/html",
           post={"mimeType": "application/x-www-form-urlencoded",
                 "params": [{"name": "username", "value": "alice"},
                            {"name": "password", "value": "hunter2hunter2"}]}),
        _e("GET", "https://cdn.other.test/api/config", resp={"a": 1}),
    )


# --------------------------------------------------------------------- routes
@pytest.mark.parametrize(
    ("path", "template", "names"),
    [
        ("/users/41", "/users/{userId}", ["userId"]),
        ("/api/users/41/orders/7", "/api/users/{userId}/orders/{orderId}",
         ["userId", "orderId"]),
        ("/categories/3", "/categories/{categoryId}", ["categoryId"]),
        ("/a/3f2a9c1e-1111-2222-3333-444455556666", "/a/{aId}", ["aId"]),
        ("/files/123.json", "/files/{fileId}.json", ["fileId"]),
        ("/posts/how-to-clean-a-mug", "/posts/{postSlug}", ["postSlug"]),
        ("/compare/1/2", "/compare/{compareId}/{id}", ["compareId", "id"]),
        ("/about-us", "/about-us", []),
        ("/", "/", []),
    ],
)
def test_template_path(path: str, template: str, names: list[str]) -> None:
    got, params = template_path(path)
    assert got == template
    assert [n for n, _, _ in params] == names


def test_samples_of_one_route_become_one_typed_operation() -> None:
    spec = infer_openapi(_shop()).spec
    op = spec["paths"]["/api/products/{productId}"]["get"]
    assert op["x-observed-samples"] == 3
    (param,) = op["parameters"]
    assert param["schema"] == {"type": "integer", "example": 41}
    assert set(op["responses"]) == {"200", "404"}
    body = op["responses"]["200"]["content"]["application/json"]["schema"]
    assert body["properties"]["price"]["type"] == "number"  # 9.5 and 7 → number
    assert body["properties"]["discount"] == {"type": "integer", "nullable": True}


def test_query_types_required_and_observed_values() -> None:
    op = infer_openapi(_shop()).spec["paths"]["/api/products"]["get"]
    params = {p["name"]: p for p in op["parameters"]}
    assert params["page"]["required"] is True
    assert params["page"]["schema"]["type"] == "integer"
    # Two distinct enum-like values: listed, but not declared an enum.
    assert params["sort"]["schema"]["x-observed-values"] == ["asc", "desc"]
    assert "enum" not in params["sort"]["schema"]


def test_optional_body_field_is_not_required() -> None:
    op = infer_openapi(_shop()).spec["paths"]["/api/orders"]["post"]
    schema = op["requestBody"]["content"]["application/json"]["schema"]
    assert schema["required"] == ["email", "productId", "qty"]  # coupon seen once of two
    assert "coupon" in schema["properties"]
    assert op["security"] == [{"bearerAuth": []}]


def test_mixed_types_widen() -> None:
    spec = infer_openapi(_har(
        _e("GET", f"{API}/x?v=1", qs=[("v", "1")], resp={}),
        _e("GET", f"{API}/x?v=1.5", qs=[("v", "1.5")], resp={}),
        _e("GET", f"{API}/y?v=1", qs=[("v", "1")], resp={}),
        _e("GET", f"{API}/y?v=abc", qs=[("v", "abc")], resp={}),
    )).spec
    assert spec["paths"]["/x"]["get"]["parameters"][0]["schema"]["type"] == "number"
    assert spec["paths"]["/y"]["get"]["parameters"][0]["schema"]["type"] == "string"


# ------------------------------------------------------- nothing secret leaks
def test_no_credential_or_personal_value_is_copied() -> None:
    result = infer_openapi(_shop())
    text = to_yaml(result.spec) + json.dumps(result.spec)
    for secret in ("hunter2", JWT[:20], "AbCdEf0123", "abc123secret", "real.person",
                   "other@corp", "alice"):
        assert secret not in text, secret
    login = result.spec["paths"]["/login"]["post"]["requestBody"]["content"]
    props = login["application/x-www-form-urlencoded"]["schema"]["properties"]
    assert "example" not in props["password"] and "example" not in props["username"]
    order = result.spec["paths"]["/api/orders"]["post"]["requestBody"]["content"]
    email = order["application/json"]["schema"]["properties"]["email"]
    assert email == {"type": "string", "format": "email", "example": "user@example.com"}


def test_query_credential_becomes_a_scheme_not_a_parameter() -> None:
    spec = infer_openapi(_shop()).spec
    op = spec["paths"]["/api/search"]["get"]
    assert [p["name"] for p in op["parameters"]] == ["q"]
    assert op["security"] == [{"apiKeyQuery": []}]
    assert spec["components"]["securitySchemes"]["apiKeyQuery"] == {
        "type": "apiKey", "in": "query", "name": "api_key",
    }


def test_free_text_values_are_not_listed() -> None:
    spec = infer_openapi(_har(
        _e("GET", f"{API}/s?q=red+hat", qs=[("q", "red hat")], resp={}),
        _e("GET", f"{API}/s?q=john.smith%40mail.com", qs=[("q", "john.smith@mail.com")],
           resp={}),
    )).spec
    schema = spec["paths"]["/s"]["get"]["parameters"][0]["schema"]
    assert "x-observed-values" not in schema
    assert "john.smith" not in json.dumps(spec)


# ------------------------------------------------------------- what is kept
def test_skips_are_counted_and_other_hosts_named() -> None:
    result = infer_openapi(_shop())
    assert result.skipped == {
        "page": 1, "static": 1, "analytics": 1, "preflight": 1, "other_host": 1,
    }
    assert any("cdn.other.test" in w for w in result.warnings)
    assert any("cookies" in w for w in result.warnings)
    assert result.spec["servers"] == [{"url": API}]


def test_host_can_be_chosen() -> None:
    result = infer_openapi(_shop(), include_hosts={"cdn.other.test"})
    assert list(result.spec["paths"]) == ["/api/config"]
    assert result.spec["servers"] == [{"url": "https://cdn.other.test"}]


def test_not_a_capture() -> None:
    result = infer_openapi("{}")
    assert result.operations == 0 and result.warnings


def test_round_trips_through_the_scanners_own_importer() -> None:
    spec = infer_openapi(_shop()).spec
    imported = parse_openapi(spec)
    keys = {op.key for op in imported.operations}
    assert "GET /api/products/{productId}" in keys and "POST /api/orders" in keys
    product = next(i for i in imported.inputs if i.name == "productId")
    assert product.example_value == "41"  # the observed id, not an invented "1"
    assert {s.name for s in imported.auth_schemes} == {"apiKeyQuery", "bearerAuth"}


def test_deterministic() -> None:
    a, b = infer_openapi(_shop()).spec, infer_openapi(_shop()).spec
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


# ----------------------------------------------------------------- API + CLI
def test_infer_route() -> None:
    apimain.state = AppState(audit_path=None)
    client = TestClient(apimain.app)
    r = client.post("/api-definitions/infer", json={"content": _shop()})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["operations"] == 5 and body["samples"] == 9
    assert body["openapi"]["openapi"] == "3.0.3"
    not_har = client.post("/api-definitions/infer", json={"content": "openapi: 3.0.0"})
    assert not_har.status_code == 422
    only_static = _har(_e("GET", f"{API}/a.png", mime="image/png"))
    assert client.post("/api-definitions/infer", json={"content": only_static}).status_code == 422


def test_cli(tmp_path, capsys) -> None:  # type: ignore[no-untyped-def]
    har = tmp_path / "shop.har"
    har.write_text(_shop())
    out = tmp_path / "api.yaml"
    assert cli_main(["infer-openapi", str(har), "-o", str(out)]) == 0
    assert out.read_text().startswith("openapi: 3.0.3")
    assert "inferred 5 operation(s) from 9 request(s)" in capsys.readouterr().err

    out_json = tmp_path / "api.json"
    assert cli_main(["infer-openapi", str(har), "-o", str(out_json)]) == 0
    assert json.loads(out_json.read_text())["openapi"] == "3.0.3"

    not_har = tmp_path / "x.json"
    not_har.write_text('{"openapi": "3.0.0"}')
    assert cli_main(["infer-openapi", str(not_har)]) == 2
    empty = tmp_path / "empty.har"
    empty.write_text(_har(_e("GET", f"{API}/a.png", mime="image/png")))
    assert cli_main(["infer-openapi", str(empty)]) == 3
