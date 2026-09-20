"""SAML 2.0 service provider: SP-initiated login, HTTP-Redirect AuthnRequest,
HTTP-POST assertion consumer. Pure Python (signxml on lxml + cryptography); no
xmlsec1 binary.

Validation is written against XML signature wrapping first and everything else
second:

* the document is parsed with a hardened parser (no entities, no network, no DTD,
  no huge trees; comments and processing instructions stripped so a comment inside
  a NameID cannot truncate what we read) and any DOCTYPE is refused outright;
* exactly one ``Assertion`` may exist anywhere in the document; an
  ``EncryptedAssertion`` is refused (not supported);
* signatures are verified with signxml against the configured IdP certificate only
  (``x509_cert=``), never a certificate carried in the message, with the signature
  required to be a direct child of the element it signs, exactly one reference,
  and SHA-2 algorithms only;
* every identity read (issuer, subject, conditions, attributes, InResponseTo) comes
  from the element signxml returns as ``signed_xml`` — never from the original
  tree. When only the Assertion is signed, the enclosing Response's Destination and
  Status are still checked, but those checks can only reject, never grant;
* Destination and Recipient equal the ACS URL, Issuer equals the IdP entity id,
  Audience equals the SP entity id, and NotBefore / NotOnOrAfter hold with 60 s skew.

The caller then consumes the InResponseTo request id (single use, unexpired).
"""

from __future__ import annotations

import base64
import zlib
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode
from xml.sax.saxutils import escape, quoteattr

from cryptography import x509
from lxml import etree
from signxml import InvalidInput, InvalidSignature, XMLVerifier
from signxml.algorithms import DigestAlgorithm, SignatureMethod
from signxml.exceptions import InvalidCertificate, InvalidDigest
from signxml.verifier import SignatureConfiguration

NS = {
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
    "md": "urn:oasis:names:tc:SAML:2.0:metadata",
}
_P = "{" + NS["samlp"] + "}"
_A = "{" + NS["saml"] + "}"
_DS = "{" + NS["ds"] + "}"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
SKEW = timedelta(seconds=60)
MAX_RESPONSE_BYTES = 512_000

_SIGNATURE_METHODS = frozenset({
    SignatureMethod.RSA_SHA256, SignatureMethod.RSA_SHA384, SignatureMethod.RSA_SHA512,
    SignatureMethod.ECDSA_SHA256, SignatureMethod.ECDSA_SHA384, SignatureMethod.ECDSA_SHA512,
    SignatureMethod.SHA256_RSA_MGF1, SignatureMethod.SHA384_RSA_MGF1,
    SignatureMethod.SHA512_RSA_MGF1,
})
_DIGESTS = frozenset({DigestAlgorithm.SHA256, DigestAlgorithm.SHA384, DigestAlgorithm.SHA512})
# Signature must be a direct child of the element being verified, with one reference.
_EXPECT = SignatureConfiguration(
    require_x509=False, location="./", expect_references=1,
    signature_methods=_SIGNATURE_METHODS, digest_algorithms=_DIGESTS,
)


class SamlError(Exception):
    """A rejected SAML message. ``reason`` is a short code safe to audit and show."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)


def hardened_parser() -> etree.XMLParser:
    return etree.XMLParser(
        resolve_entities=False, no_network=True, huge_tree=False, load_dtd=False,
        dtd_validation=False, remove_comments=True, remove_pis=True,
    )


def parse_xml(raw: bytes) -> etree._Element:
    if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise SamlError("malformed_response", "DTDs are not accepted")
    try:
        root = etree.fromstring(raw, hardened_parser())
    except etree.XMLSyntaxError as exc:
        raise SamlError("malformed_response", "not well-formed XML") from exc
    if root.getroottree().docinfo.doctype:
        raise SamlError("malformed_response", "DTDs are not accepted")
    return root


def load_certificate(pem: str) -> x509.Certificate:
    """Parse and sanity-check the IdP certificate (raises ValueError)."""
    try:
        return x509.load_pem_x509_certificate(pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError("idp_x509_cert is not a valid PEM certificate") from exc


def _now_iso(now: datetime) -> str:
    return now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise SamlError("malformed_response", "bad timestamp") from exc
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _text(el: etree._Element | None) -> str:
    return "".join(el.itertext()).strip() if el is not None else ""


# ----------------------------------------------------------------- outbound
def sp_metadata(entity_id: str, acs_url: str) -> bytes:
    xml = (
        f'<md:EntityDescriptor xmlns:md="{NS["md"]}" entityID={quoteattr(entity_id)}>'
        f'<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" '
        f'protocolSupportEnumeration="{NS["samlp"]}">'
        "<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
        "</md:NameIDFormat>"
        '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
        f'Location={quoteattr(acs_url)} index="0" isDefault="true"/>'
        "</md:SPSSODescriptor></md:EntityDescriptor>"
    )
    return b'<?xml version="1.0" encoding="UTF-8"?>\n' + xml.encode("utf-8")


def authn_request(
    request_id: str, *, sp_entity_id: str, acs_url: str, idp_sso_url: str, now: datetime
) -> str:
    return (
        f'<samlp:AuthnRequest xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" '
        f'ID={quoteattr(request_id)} Version="2.0" IssueInstant="{_now_iso(now)}" '
        f"Destination={quoteattr(idp_sso_url)} AssertionConsumerServiceURL={quoteattr(acs_url)} "
        'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
        f"<saml:Issuer>{escape(sp_entity_id)}</saml:Issuer>"
        '<samlp:NameIDPolicy AllowCreate="true" '
        'Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"/>'
        "</samlp:AuthnRequest>"
    )


def redirect_url(idp_sso_url: str, request_xml: str, relay_state: str) -> str:
    """HTTP-Redirect binding: raw DEFLATE, base64, URL-encoded."""
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = compressor.compress(request_xml.encode("utf-8")) + compressor.flush()
    query = urlencode({
        "SAMLRequest": base64.b64encode(deflated).decode("ascii"),
        "RelayState": relay_state,
    })
    sep = "&" if "?" in idp_sso_url else "?"
    return f"{idp_sso_url}{sep}{query}"


# ------------------------------------------------------------------ inbound
@dataclass
class SamlAssertion:
    in_response_to: str
    name_id: str
    name_id_format: str
    issuer: str
    attributes: dict[str, list[str]] = field(default_factory=dict)


def _verify(element: etree._Element, cert_pem: str) -> etree._Element:
    try:
        result = XMLVerifier().verify(element, x509_cert=cert_pem, expect_config=_EXPECT)
    except (InvalidSignature, InvalidDigest, InvalidCertificate, InvalidInput) as exc:
        raise SamlError("invalid_signature", type(exc).__name__) from exc
    except Exception as exc:  # noqa: BLE001 — any verifier failure is a rejection
        raise SamlError("invalid_signature", type(exc).__name__) from exc
    if isinstance(result, list):  # expect_references=1 makes this unreachable
        raise SamlError("invalid_signature", "multiple references")
    return result.signed_xml


def validate_response(
    saml_response_b64: str, *, idp_cert_pem: str, idp_entity_id: str, sp_entity_id: str,
    acs_url: str, want_assertions_signed: bool = True, now: datetime | None = None,
) -> SamlAssertion:
    now = now or datetime.now(UTC)
    if len(saml_response_b64) > MAX_RESPONSE_BYTES:
        raise SamlError("malformed_response", "too large")
    try:
        raw = base64.b64decode(saml_response_b64, validate=False)
    except (ValueError, TypeError) as exc:
        raise SamlError("malformed_response", "not base64") from exc
    root = parse_xml(raw)
    if root.tag != f"{_P}Response":
        raise SamlError("malformed_response", "not a SAML Response")

    # Structure checks on the untrusted tree. These only reject.
    if root.findall(f".//{_A}EncryptedAssertion"):
        raise SamlError("unsupported", "encrypted assertions are not supported")
    anywhere = root.findall(f".//{_A}Assertion")
    if len(anywhere) != 1:
        raise SamlError(
            "multiple_assertions" if anywhere else "no_assertion",
            f"{len(anywhere)} assertions in response",
        )
    direct = root.findall(f"{_A}Assertion")
    if len(direct) != 1:
        raise SamlError("malformed_response", "assertion is not a child of the response")

    response_view = root  # reject-only reads until a Response signature is verified
    candidate = direct[0]
    response_verified = False
    if root.find(f"{_DS}Signature") is not None:
        signed = _verify(root, idp_cert_pem)
        if signed.tag != f"{_P}Response" or signed.get("ID") != root.get("ID"):
            raise SamlError("invalid_signature", "signature does not cover the response")
        inner = signed.findall(f".//{_A}Assertion")
        if len(inner) != 1 or inner[0].getparent() is not signed:
            raise SamlError("multiple_assertions", "signed response assertion count")
        response_view, candidate, response_verified = signed, inner[0], True

    if candidate.find(f"{_DS}Signature") is not None:
        standalone = etree.fromstring(etree.tostring(candidate), hardened_parser())
        assertion = _verify(standalone, idp_cert_pem)
        if assertion.tag != f"{_A}Assertion" or assertion.get("ID") != standalone.get("ID"):
            raise SamlError("invalid_signature", "signature does not cover the assertion")
    elif response_verified and not want_assertions_signed:
        assertion = candidate
    else:
        raise SamlError("assertion_not_signed")

    # Response envelope (from the verified response when it was signed).
    if response_view.get("Destination") != acs_url:
        raise SamlError("wrong_destination")
    status = response_view.find(f"{_P}Status/{_P}StatusCode")
    if status is None or status.get("Value") != SUCCESS:
        raise SamlError("idp_error", "status is not Success")
    response_issuer = response_view.find(f"{_A}Issuer")
    if response_issuer is not None and _text(response_issuer) != idp_entity_id:
        raise SamlError("wrong_issuer")

    # Everything below reads only the signed assertion.
    if _text(assertion.find(f"{_A}Issuer")) != idp_entity_id:
        raise SamlError("wrong_issuer")
    subject = assertion.find(f"{_A}Subject")
    name_id_el = subject.find(f"{_A}NameID") if subject is not None else None
    name_id = _text(name_id_el)
    if not name_id:
        raise SamlError("malformed_response", "no NameID")

    in_response_to = ""
    confirmation_problem = "no bearer subject confirmation"
    for sc in subject.findall(f"{_A}SubjectConfirmation"):
        if sc.get("Method") != BEARER:
            continue
        data = sc.find(f"{_A}SubjectConfirmationData")
        if data is None:
            continue
        if data.get("Recipient") != acs_url:
            confirmation_problem = "wrong_recipient"
            continue
        not_after = _parse_time(data.get("NotOnOrAfter"))
        if not_after is None or now >= not_after + SKEW:
            confirmation_problem = "expired"
            continue
        not_before = _parse_time(data.get("NotBefore"))
        if not_before is not None and now + SKEW < not_before:
            confirmation_problem = "not_yet_valid"
            continue
        if not data.get("InResponseTo"):
            confirmation_problem = "unsolicited_response"
            continue
        in_response_to = data.get("InResponseTo", "")
        break
    if not in_response_to:
        reason = confirmation_problem
        raise SamlError(reason if " " not in reason else "invalid_subject_confirmation", reason)
    outer_irt = response_view.get("InResponseTo")
    if outer_irt is not None and outer_irt != in_response_to:
        raise SamlError("in_response_to_mismatch")

    conditions = assertion.find(f"{_A}Conditions")
    if conditions is None:
        raise SamlError("malformed_response", "no Conditions")
    not_before = _parse_time(conditions.get("NotBefore"))
    if not_before is not None and now + SKEW < not_before:
        raise SamlError("not_yet_valid")
    not_after = _parse_time(conditions.get("NotOnOrAfter"))
    if not_after is not None and now >= not_after + SKEW:
        raise SamlError("expired")
    restrictions = conditions.findall(f"{_A}AudienceRestriction")
    if not restrictions:
        raise SamlError("wrong_audience", "no AudienceRestriction")
    for restriction in restrictions:  # every restriction must admit us
        if sp_entity_id not in [_text(a) for a in restriction.findall(f"{_A}Audience")]:
            raise SamlError("wrong_audience")

    attributes: dict[str, list[str]] = {}
    for attr in assertion.findall(f"{_A}AttributeStatement/{_A}Attribute"):
        name = attr.get("Name") or ""
        values = [_text(v) for v in attr.findall(f"{_A}AttributeValue")]
        attributes.setdefault(name, []).extend(v for v in values if v)

    return SamlAssertion(
        in_response_to=in_response_to,
        name_id=name_id,
        name_id_format=name_id_el.get("Format", "") if name_id_el is not None else "",
        issuer=idp_entity_id,
        attributes=attributes,
    )
