"""SAML 2.0 SSO end to end: a test IdP key/cert signs responses with signxml, and
every class of forged, wrapped, replayed or misdirected response is refused."""

from __future__ import annotations

import base64
import datetime as dt
import uuid
import zlib
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from lxml import etree
from signxml import XMLSigner

import api.main as apimain
from api import auth_saml
from api.state import AppState

DASH = "https://dash.example.test"
API = "https://api.example.test"
ACS = f"{API}/auth/sso/saml/acs"
SP = f"{API}/auth/sso/saml/metadata"
IDP = "https://idp.example.test/saml"
ADMIN_PW = "Admin-Secret-2026"
NS_P = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_A = "urn:oasis:names:tc:SAML:2.0:assertion"


def _identity(cn: str) -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return (
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()),
        cert.public_bytes(serialization.Encoding.PEM),
    )


IDP_KEY, IDP_CERT = _identity("test-idp")
EVIL_KEY, EVIL_CERT = _identity("evil-idp")


def _iso(delta_s: int) -> str:
    return (dt.datetime.now(dt.UTC) + dt.timedelta(seconds=delta_s)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _assertion_xml(request_id: str, *, name_id: str = "alice@corp.example",
                   audience: str = SP, recipient: str = ACS, issuer: str = IDP,
                   not_after: int = 300, not_before: int = -30,
                   attributes: dict | None = None, assertion_id: str | None = None) -> str:
    attrs = attributes if attributes is not None else {"groups": ["sec-team"],
                                                        "role": ["dast-admins"]}
    attr_xml = "".join(
        f'<saml:Attribute Name="{name}">' + "".join(
            f"<saml:AttributeValue>{v}</saml:AttributeValue>" for v in values
        ) + "</saml:Attribute>"
        for name, values in attrs.items()
    )
    return (
        f'<saml:Assertion xmlns:saml="{NS_A}" ID="{assertion_id or "_a" + uuid.uuid4().hex}" '
        f'Version="2.0" IssueInstant="{_iso(0)}">'
        f"<saml:Issuer>{issuer}</saml:Issuer>"
        "<saml:Subject>"
        '<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">'
        f"{name_id}</saml:NameID>"
        '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
        f'<saml:SubjectConfirmationData InResponseTo="{request_id}" Recipient="{recipient}" '
        f'NotOnOrAfter="{_iso(not_after)}"/>'
        "</saml:SubjectConfirmation></saml:Subject>"
        f'<saml:Conditions NotBefore="{_iso(not_before)}" NotOnOrAfter="{_iso(not_after)}">'
        f"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience>"
        "</saml:AudienceRestriction></saml:Conditions>"
        f'<saml:AuthnStatement AuthnInstant="{_iso(0)}"/>'
        f"<saml:AttributeStatement>{attr_xml}</saml:AttributeStatement>"
        "</saml:Assertion>"
    )


def _sign(xml: str, key: bytes = IDP_KEY, cert: bytes = IDP_CERT) -> etree._Element:
    element = etree.fromstring(xml.encode())
    signer = XMLSigner(c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#")
    return signer.sign(element, key=key, cert=[cert], reference_uri=element.get("ID"))


def _response(request_id: str, assertions: list, *, destination: str = ACS,
              status: str = auth_saml.SUCCESS, sign_response: bool = False,
              key: bytes = IDP_KEY, cert: bytes = IDP_CERT) -> str:
    root = etree.fromstring(
        f'<samlp:Response xmlns:samlp="{NS_P}" xmlns:saml="{NS_A}" ID="_r{uuid.uuid4().hex}" '
        f'Version="2.0" IssueInstant="{_iso(0)}" Destination="{destination}" '
        f'InResponseTo="{request_id}"><saml:Issuer>{IDP}</saml:Issuer>'
        f'<samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status>'
        "</samlp:Response>".encode()
    )
    for a in assertions:
        root.append(a if isinstance(a, etree._Element) else etree.fromstring(a.encode()))
    if sign_response:
        root = _sign(etree.tostring(root).decode(), key, cert)
    return base64.b64encode(etree.tostring(root)).decode()


@pytest.fixture
def env(monkeypatch):  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_PUBLIC_URL", DASH)
    monkeypatch.setenv("DAST_API_PUBLIC_URL", API)
    apimain.state = AppState(audit_path=None, auth_enabled=True)
    apimain.state.create_user("root", ADMIN_PW, role="admin")
    client = TestClient(apimain.app)
    admin = client.post("/login", json={"username": "root", "password": ADMIN_PW}).json()["token"]
    return client, {"Authorization": f"Bearer {admin}"}


def _configure(client: TestClient, admin: dict, **overrides) -> dict:  # type: ignore[no-untyped-def]
    body = {
        "enabled": True, "idp_entity_id": IDP, "idp_sso_url": "https://idp.example.test/sso",
        "idp_x509_cert": IDP_CERT.decode(), "attribute_role": "role",
        "attribute_groups": "groups", "role_mapping": {"dast-admins": "operator"},
        "default_role": "viewer", "auto_provision": True,
    }
    body.update(overrides)
    r = client.put("/auth/sso/saml", json=body, headers=admin)
    assert r.status_code == 200, r.text
    return r.json()


def _start(client: TestClient, redirect: str = "/scans") -> tuple[str, str]:
    r = client.get("/auth/sso/saml/login", params={"redirect": redirect},
                   follow_redirects=False)
    assert r.status_code == 302, r.text
    query = {k: v[0] for k, v in parse_qs(urlsplit(r.headers["location"]).query).items()}
    xml = zlib.decompress(base64.b64decode(query["SAMLRequest"]), -15)
    request = etree.fromstring(xml)
    assert request.get("AssertionConsumerServiceURL") == ACS
    assert request.find(f"{{{NS_A}}}Issuer").text == SP
    return request.get("ID"), query["RelayState"]


def _post(client: TestClient, saml_response: str, relay: str) -> dict:
    r = client.post("/auth/sso/saml/acs", data={"SAMLResponse": saml_response,
                                               "RelayState": relay}, follow_redirects=False)
    assert r.status_code == 303, r.text
    location = r.headers["location"]
    return {"location": location,
            **{k: v[0] for k, v in parse_qs(urlsplit(location).fragment).items()}}


def _no_saml_users() -> bool:
    return apimain.state.repo.find_users(auth_source="saml") == []


# ------------------------------------------------------------------ happy path
def test_saml_flow_provisions_maps_and_signs_in(env) -> None:  # type: ignore[no-untyped-def]
    client, admin = env
    ws = client.post("/workspaces", json={"name": "Security"}, headers=admin).json()
    config = _configure(client, admin, group_workspace_mapping={"sec-team": ws["id"]})
    assert config["sp_entity_id"] == SP and config["acs_url"] == ACS
    metadata = client.get("/auth/sso/saml/metadata")
    assert metadata.status_code == 200 and ACS.encode() in metadata.content

    request_id, relay = _start(client)
    result = _post(client, _response(request_id, [_sign(_assertion_xml(request_id))]), relay)
    assert result["location"].startswith(f"{DASH}/scans#sso_code="), result
    body = client.post("/auth/sso/exchange", json={"code": result["sso_code"]}).json()
    assert body["username"] == "alice@corp.example" and body["role"] == "operator"
    me = client.get("/me", headers={"Authorization": f"Bearer {body['token']}"}).json()
    assert me["auth_source"] == "saml"
    members = client.get(f"/workspaces/{ws['id']}/members", headers=admin).json()
    assert [m["user_id"] for m in members] == [me["id"]]
    providers = client.get("/auth/sso/providers").json()["providers"]
    assert [p["kind"] for p in providers] == ["saml"]
    assert providers[0]["name"] == "SAML"
    assert _configure(client, admin, display_name="Azure AD")["display_name"] == "Azure AD"
    assert client.get("/auth/sso/providers").json()["providers"][0]["name"] == "Azure AD"


def test_signed_response_and_signed_assertion(env) -> None:  # type: ignore[no-untyped-def]
    client, admin = env
    _configure(client, admin)
    request_id, relay = _start(client)
    resp = _response(request_id, [_sign(_assertion_xml(request_id))], sign_response=True)
    assert "sso_code" in _post(client, resp, relay)


def test_response_only_signature_needs_want_assertions_signed_off(env) -> None:  # type: ignore[no-untyped-def]
    client, admin = env
    _configure(client, admin)
    request_id, relay = _start(client)
    resp = _response(request_id, [_assertion_xml(request_id)], sign_response=True)
    assert _post(client, resp, relay)["sso_error"] == "assertion_not_signed"
    _configure(client, admin, want_assertions_signed=False)
    request_id, relay = _start(client)
    resp = _response(request_id, [_assertion_xml(request_id)], sign_response=True)
    assert "sso_code" in _post(client, resp, relay)


def test_comment_in_name_id_does_not_truncate(env) -> None:  # type: ignore[no-untyped-def]
    client, admin = env
    _configure(client, admin)
    request_id, relay = _start(client)
    signed = etree.tostring(_sign(_assertion_xml(request_id,
                                                 name_id="alice@corp.example.evil.test")))
    tampered = signed.replace(b"alice@corp.example.evil.test",
                              b"alice@corp.example<!---->.evil.test")
    result = _post(client, _response(request_id, [etree.fromstring(tampered)]), relay)
    body = client.post("/auth/sso/exchange", json={"code": result["sso_code"]}).json()
    assert body["username"] == "alice@corp.example.evil.test"


# ------------------------------------------------------------------- negatives
def _expect(env, reason: str, build) -> None:  # type: ignore[no-untyped-def]
    client, admin = env
    _configure(client, admin)
    request_id, relay = _start(client)
    result = _post(client, build(request_id), relay)
    assert result.get("sso_error") == reason, result
    assert "sso_code" not in result and _no_saml_users()


def test_unsigned_assertion_rejected(env) -> None:  # type: ignore[no-untyped-def]
    _expect(env, "assertion_not_signed",
            lambda rid: _response(rid, [_assertion_xml(rid)]))


def test_signature_by_other_certificate_rejected(env) -> None:  # type: ignore[no-untyped-def]
    _expect(env, "invalid_signature",
            lambda rid: _response(rid, [_sign(_assertion_xml(rid), EVIL_KEY, EVIL_CERT)]))


def test_tampered_signed_assertion_rejected(env) -> None:  # type: ignore[no-untyped-def]
    def build(rid: str) -> str:
        signed = etree.tostring(_sign(_assertion_xml(rid)))
        forged = signed.replace(b"alice@corp.example", b"root@corp.example")
        return _response(rid, [etree.fromstring(forged)])

    _expect(env, "invalid_signature", build)


def test_wrapped_assertion_rejected(env) -> None:  # type: ignore[no-untyped-def]
    """A genuinely signed assertion plus an injected unsigned one."""
    def sibling(rid: str) -> str:
        evil = _assertion_xml(rid, name_id="root@corp.example")
        return _response(rid, [evil, _sign(_assertion_xml(rid))])

    _expect(env, "multiple_assertions", sibling)


def test_wrapped_assertion_nested_in_extensions_rejected(env) -> None:  # type: ignore[no-untyped-def]
    def nested(rid: str) -> str:
        signed = _sign(_assertion_xml(rid))
        evil = etree.fromstring(_assertion_xml(rid, name_id="root@corp.example").encode())
        raw = base64.b64decode(_response(rid, [evil]))
        root = etree.fromstring(raw)
        ext = etree.SubElement(root, f"{{{NS_P}}}Extensions")
        ext.append(signed)
        return base64.b64encode(etree.tostring(root)).decode()

    _expect(env, "multiple_assertions", nested)


def test_signature_moved_onto_evil_assertion_rejected(env) -> None:  # type: ignore[no-untyped-def]
    """The original signature (referencing the genuine ID) grafted onto a forged
    assertion that reuses that ID: the digest no longer matches."""
    def graft(rid: str) -> str:
        signed = _sign(_assertion_xml(rid, assertion_id="_fixed"))
        evil = etree.fromstring(_assertion_xml(rid, name_id="root@corp.example",
                                               assertion_id="_fixed").encode())
        evil.append(signed.find("{http://www.w3.org/2000/09/xmldsig#}Signature"))
        return _response(rid, [evil])

    _expect(env, "invalid_signature", graft)


def test_wrong_audience_rejected(env) -> None:  # type: ignore[no-untyped-def]
    _expect(env, "wrong_audience",
            lambda rid: _response(rid, [_sign(_assertion_xml(rid, audience="https://other/"))]))


def test_expired_assertion_rejected(env) -> None:  # type: ignore[no-untyped-def]
    _expect(env, "expired",
            lambda rid: _response(rid, [_sign(_assertion_xml(rid, not_after=-120))]))


def test_not_yet_valid_rejected(env) -> None:  # type: ignore[no-untyped-def]
    _expect(env, "not_yet_valid",
            lambda rid: _response(rid, [_sign(_assertion_xml(rid, not_before=600,
                                                             not_after=900))]))


def test_wrong_destination_rejected(env) -> None:  # type: ignore[no-untyped-def]
    _expect(env, "wrong_destination",
            lambda rid: _response(rid, [_sign(_assertion_xml(rid))],
                                  destination="https://evil.example/acs"))


def test_wrong_recipient_rejected(env) -> None:  # type: ignore[no-untyped-def]
    _expect(env, "wrong_recipient",
            lambda rid: _response(rid, [_sign(_assertion_xml(rid,
                                                             recipient="https://evil/acs"))]))


def test_wrong_issuer_rejected(env) -> None:  # type: ignore[no-untyped-def]
    _expect(env, "wrong_issuer",
            lambda rid: _response(rid, [_sign(_assertion_xml(rid, issuer="https://evil/"))]))


def test_idp_error_status_rejected(env) -> None:  # type: ignore[no-untyped-def]
    _expect(env, "idp_error",
            lambda rid: _response(rid, [_sign(_assertion_xml(rid))],
                                  status="urn:oasis:names:tc:SAML:2.0:status:Responder"))


def test_doctype_rejected(env) -> None:  # type: ignore[no-untyped-def]
    def build(rid: str) -> str:
        raw = base64.b64decode(_response(rid, [_sign(_assertion_xml(rid))]))
        return base64.b64encode(b'<!DOCTYPE r [<!ENTITY x "y">]>' + raw).decode()

    _expect(env, "malformed_response", build)


def test_replayed_in_response_to_rejected(env) -> None:  # type: ignore[no-untyped-def]
    client, admin = env
    _configure(client, admin)
    request_id, relay = _start(client)
    resp = _response(request_id, [_sign(_assertion_xml(request_id))])
    assert "sso_code" in _post(client, resp, relay)
    assert _post(client, resp, relay)["sso_error"] == "unknown_or_replayed_request"
    # An unsolicited response for an id we never issued.
    forged = _response("_never-issued", [_sign(_assertion_xml("_never-issued"))])
    assert _post(client, forged, relay)["sso_error"] == "unknown_or_replayed_request"


def test_relay_state_mismatch_rejected(env) -> None:  # type: ignore[no-untyped-def]
    client, admin = env
    _configure(client, admin)
    request_id, _ = _start(client)
    resp = _response(request_id, [_sign(_assertion_xml(request_id))])
    assert _post(client, resp, "not-the-relay")["sso_error"] == "relay_state_mismatch"


def test_config_validation_and_admin_only(env) -> None:  # type: ignore[no-untyped-def]
    client, admin = env
    bad = client.put("/auth/sso/saml", json={"enabled": True, "idp_entity_id": IDP,
                                             "idp_sso_url": "https://idp/sso",
                                             "idp_x509_cert": "not a cert"}, headers=admin)
    assert bad.status_code == 422
    assert client.get("/auth/sso/saml").status_code == 401
    assert client.get("/auth/sso/saml/login", follow_redirects=False).status_code == 404
