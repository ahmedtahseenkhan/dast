"""SOAP, RAML and WADL — the descriptions an estate still has when it has no OpenAPI.

SOAP in particular is invisible to everything a REST scanner does: one URL, one
method, one content type, and the operation being invoked buried in an XML envelope.
A crawl finds a single endpoint. The WSDL is the contract, and it plays the same role
here that an OpenAPI document does for REST.

Two properties run through all three and are the reason for most of the tests below:

* **The operator's URL wins over the document's.** Every one of these formats carries
  the address of wherever it was generated — routinely an internal hostname that is
  not the host the scan was authorized for.
* **A probe must be a valid document.** An envelope the service rejects as malformed
  has tested the XML parser, not the handler behind it.
"""

from __future__ import annotations

from scanner.importers import detect_format, parse_definition
from scanner.inputs import InputLocation
from scanner.transport import VALUE_PLACEHOLDER, mutate

WSDL = """<?xml version="1.0"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"
             xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
             xmlns:xsd="http://www.w3.org/2001/XMLSchema"
             xmlns:tns="urn:shop" targetNamespace="urn:shop">
  <types>
    <xsd:schema targetNamespace="urn:shop">
      <xsd:element name="GetUser">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="id" type="xsd:int"/>
          <xsd:element name="email" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
    </xsd:schema>
  </types>
  <message name="GetUserReq"><part name="parameters" element="tns:GetUser"/></message>
  <portType name="ShopPort">
    <operation name="GetUser"><input message="tns:GetUserReq"/></operation>
  </portType>
  <binding name="ShopBinding" type="tns:ShopPort">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="GetUser"><soap:operation soapAction="urn:shop#GetUser"/></operation>
  </binding>
  <service name="ShopService">
    <port name="ShopPort" binding="tns:ShopBinding">
      <soap:address location="http://legacy.internal/shop/soap"/>
    </port>
  </service>
</definitions>
"""

RAML = """#%RAML 1.0
title: Shop
baseUri: https://legacy.internal/{version}
version: v2
/users:
  get:
    queryParameters:
      limit: {type: integer, default: 20}
  /{id}:
    uriParameters:
      id: {type: string}
    get:
    delete:
"""

WADL = """<?xml version="1.0"?>
<application xmlns="http://wadl.dev.java.net/2009/02">
  <resources base="https://legacy.internal/api">
    <resource path="users">
      <method name="GET"><request>
        <param name="limit" style="query" type="xsd:int" default="20"/>
      </request></method>
      <resource path="{id}">
        <param name="id" style="template" type="xsd:string"/>
        <method name="GET"/>
        <method name="DELETE"/>
      </resource>
    </resource>
  </resources>
</application>
"""

TARGET = "https://api.example.com"


def _parse(document: str):  # type: ignore[no-untyped-def]
    return parse_definition("auto", document, base_url=TARGET)


# ------------------------------------------------------------- detection

def test_each_format_is_recognised_on_its_own_terms() -> None:
    """Root element for the XML ones, the version banner for RAML — not a substring
    search, so a document that merely mentions SOAP is not taken for a service."""
    assert detect_format(WSDL) == "wsdl"
    assert detect_format(WADL) == "wadl"
    assert detect_format(RAML) == "raml"
    # And the formats already supported are unaffected.
    assert detect_format('{"openapi":"3.0.0","paths":{}}') == "openapi"


# ------------------------------------------------------------------ SOAP

def test_soap_operations_become_endpoints_with_injectable_elements() -> None:
    result = _parse(WSDL)
    assert [op.key for op in result.operations] == ["POST GetUser"]
    assert {i.name for i in result.inputs} == {"/GetUser/id", "/GetUser/email"}
    assert all(i.location is InputLocation.XML_ELEMENT for i in result.inputs)


def test_a_soap_probe_is_a_complete_valid_envelope() -> None:
    """A malformed envelope is rejected by the XML parser, and the probe has tested
    the parser rather than the handler."""
    email = next(i for i in _parse(WSDL).inputs if i.name.endswith("/email"))
    probe = mutate(email, "' OR 1=1--")
    assert probe.content.startswith("<?xml")
    assert "<soap:Envelope" in probe.content and "</soap:Envelope>" in probe.content
    assert "<email>' OR 1=1--</email>" in probe.content
    # The other element keeps its own sample, so the request stays complete.
    assert "<id>1</id>" in probe.content
    assert VALUE_PLACEHOLDER not in probe.content


def test_a_payload_is_escaped_into_the_element() -> None:
    """An unescaped `<` makes the document malformed; the server then refuses it for
    a reason that says nothing about the field."""
    email = next(i for i in _parse(WSDL).inputs if i.name.endswith("/email"))
    probe = mutate(email, "<script>x</script>")
    assert "&lt;script&gt;" in probe.content
    assert "<script>" not in probe.content


def test_the_soap_action_header_is_sent() -> None:
    """SOAP 1.1 routes on this header, not the URL. Without it the service cannot
    tell which operation the envelope is for, and every probe lands on none."""
    email = next(i for i in _parse(WSDL).inputs if i.name.endswith("/email"))
    probe = mutate(email, "x")
    assert probe.headers["SOAPAction"] == "urn:shop#GetUser"
    assert probe.headers["Content-Type"].startswith("text/xml")


def test_a_soap_operation_counts_as_a_write() -> None:
    """SOAP carries no verb, so whether an operation changes state is not knowable
    from the transport. Guessing from the name would either tick everything as a
    write or send real ones unasked; the safe reading is chosen."""
    assert all(op.writes for op in _parse(WSDL).operations)


def test_xsd_types_get_values_of_the_right_shape() -> None:
    envelope = _parse(WSDL).operations[0].sample_body or ""
    assert "<id>1</id>" in envelope          # xsd:int
    assert "<email>test</email>" in envelope  # xsd:string


# ------------------------------------------------------------ RAML / WADL

def test_raml_assembles_paths_from_the_documents_shape() -> None:
    """RAML nests resources by path, so a leaf's full path only exists once its
    ancestors are walked — and a parent's uriParameters apply to it."""
    result = _parse(RAML)
    assert {op.key for op in result.operations} == {
        "GET /users", "GET /users/{id}", "DELETE /users/{id}"
    }
    assert any(i.location is InputLocation.PATH and i.name == "id" for i in result.inputs)
    assert any(i.location is InputLocation.QUERY and i.name == "limit" for i in result.inputs)


def test_raml_fills_its_version_placeholder() -> None:
    """`baseUri: .../{version}` left unfilled makes every URL unsendable."""
    assert all("/v2/" in op.url for op in _parse(RAML).operations)


def test_wadl_inherits_parent_template_parameters() -> None:
    """Reading only the leaf resource would drop the `{id}` that makes the URL valid."""
    result = _parse(WADL)
    assert {op.key for op in result.operations} == {
        "GET /users", "GET /users/{id}", "DELETE /users/{id}"
    }
    assert any(i.location is InputLocation.PATH and i.name == "id" for i in result.inputs)


def test_a_write_method_is_still_a_write_in_these_formats() -> None:
    for document in (RAML, WADL):
        ops = {op.key: op for op in _parse(document).operations}
        assert ops["DELETE /users/{id}"].writes is True
        assert ops["GET /users"].writes is False


# --------------------------------------------------------------- safety

def test_the_operators_url_wins_over_the_documents_own() -> None:
    """Every one of these carries the address of wherever it was generated. Scanning
    that instead of the host named in the authorization is the mistake the scope gate
    exists to prevent — and it should not get that far."""
    for document in (WSDL, RAML, WADL):
        result = _parse(document)
        assert result.operations, document[:40]
        for op in result.operations:
            assert op.url.startswith(TARGET), f"{op.url} escaped the target host"
            assert "legacy.internal" not in op.url


def test_a_malformed_document_is_reported_not_raised() -> None:
    from scanner.importers.wsdl import parse_wsdl

    result = parse_wsdl("<definitions><unclosed>", base_url=TARGET)
    assert result.operations == []
    assert any("could not be parsed" in w for w in result.warnings)


def test_a_schema_imported_from_elsewhere_is_reported() -> None:
    """A service whose types live at another URL would otherwise import as operations
    with no fields, and read as an API with nothing to test."""
    from scanner.importers.wsdl import parse_wsdl

    document = WSDL.replace(
        '<xsd:schema targetNamespace="urn:shop">',
        '<xsd:schema targetNamespace="urn:shop">'
        '<xsd:import schemaLocation="https://elsewhere.example.com/types.xsd"/>',
    )
    result = parse_wsdl(document, base_url=TARGET)
    assert any("imports its schema from another URL" in w for w in result.warnings)


def test_an_entity_in_a_wsdl_cannot_read_our_files() -> None:
    """These documents arrive from a customer or over the network. Resolving entities
    while reading one is how a scanner gets XXE'd by its own input."""
    from scanner.importers.wsdl import parse_wsdl

    hostile = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE definitions [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        '<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"><service name="&x;"/>'
        "</definitions>"
    )
    result = parse_wsdl(hostile, base_url=TARGET)
    assert "root:" not in str(result.operations) + " ".join(result.warnings)


def test_a_document_yielding_nothing_has_no_endpoints() -> None:
    """An empty endpoint is not a seed.

    A document with no service address, imported without a target URL, used to append
    ``""`` to the endpoint list. A blank URL in the scan's surface is bad on its own,
    but the real damage was upstream: the dispatcher decides a definition is unusable
    with ``not result.inputs and not result.endpoints``, and a list holding one empty
    string is truthy. A document with nothing in it passed that guard and imported as
    a successful scan target.
    """
    from scanner.importers.wsdl import parse_wsdl

    result = parse_wsdl('<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"/>')
    assert result.endpoints == []
    assert result.operations == []
