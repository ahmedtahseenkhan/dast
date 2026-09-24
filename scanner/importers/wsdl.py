"""Import a SOAP service from its WSDL.

SOAP is what a great many internal and government systems still run on, and it is
invisible to everything a REST scanner does: one URL, one HTTP method, one content
type, and the operation being invoked is buried in an XML envelope. A crawl finds a
single endpoint; a spec-driven scan that only understands JSON finds nothing to send.

The WSDL is the contract — every operation, every message part, every type — so it
plays the same role here that an OpenAPI document does for REST. Each operation
becomes a request with a complete SOAP envelope, and each leaf element of the request
message becomes an injectable input carrying that envelope as a template.

Parsed with lxml, already a dependency, using a hardened parser: a WSDL arrives over
the network or from a customer, and entity resolution turned on while reading
somebody's XML is how a scanner gets XXE'd by its own input.

Supported: WSDL 1.1 with SOAP 1.1 and 1.2 bindings, document/literal and rpc/literal,
and inline or imported-by-reference schema types resolved within the same document.
Not supported: WSDL 2.0 (rare in the wild), and `<xsd:import>` from another URL —
which is reported rather than passed over, because a service whose types live
elsewhere would otherwise import as operations with no fields to test.
"""

from __future__ import annotations

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import VALUE_PLACEHOLDER

from .model import ImportResult, Operation

_WSDL_NS = "http://schemas.xmlsoap.org/wsdl/"
_SOAP11 = "http://schemas.xmlsoap.org/wsdl/soap/"
_SOAP12 = "http://schemas.xmlsoap.org/wsdl/soap12/"
_XSD = "http://www.w3.org/2001/XMLSchema"

_SOAP11_ENVELOPE = "http://schemas.xmlsoap.org/soap/envelope/"
_SOAP12_ENVELOPE = "http://www.w3.org/2003/05/soap-envelope"

#: Sample values per XSD built-in. As with OpenAPI, a value the service's own
#: validator accepts — an endpoint that rejects the envelope never reaches a handler.
_SAMPLE_BY_XSD = {
    "string": "test", "normalizedString": "test", "token": "test",
    "int": "1", "integer": "1", "long": "1", "short": "1", "byte": "1",
    "unsignedInt": "1", "unsignedLong": "1", "positiveInteger": "1",
    "decimal": "1.0", "float": "1.0", "double": "1.0",
    "boolean": "true",
    "date": "2024-01-15", "dateTime": "2024-01-15T10:30:00Z", "time": "10:30:00",
    "base64Binary": "dGVzdA==", "hexBinary": "74657374",
    "anyURI": "https://example.com/resource",
}

#: How deep to follow complex types. Schemas recurse; this bounds it the same way the
#: OpenAPI flattener does.
_MAX_DEPTH = 5
_MAX_OPERATIONS = 300


def _parser():  # type: ignore[no-untyped-def]
    from lxml import etree

    # A WSDL is somebody else's XML arriving over the network. Resolving entities
    # while reading it would let a hostile document read the scanner's own files.
    return etree.XMLParser(
        resolve_entities=False, no_network=True, huge_tree=False, recover=False
    )


def looks_like_wsdl(text: str) -> bool:
    """Whether ``text`` is a WSDL document.

    Decided on the root element *in the WSDL namespace* — not on the element name
    alone, and not on a substring, so neither a bare ``<definitions/>`` nor an
    OpenAPI document that mentions SOAP is taken for a service description. The
    namespace is also what the parser matches ``portType`` and ``message`` on, so
    recognising a document without it would mean importing it as zero operations.
    """
    stripped = text.lstrip("﻿").strip()
    if not stripped.startswith("<"):
        return False
    try:
        from lxml import etree

        root = etree.fromstring(stripped.encode("utf-8", errors="replace"), parser=_parser())
    except Exception:  # noqa: BLE001 — not XML, or not parseable: not a WSDL
        return False
    return str(getattr(root, "tag", "")) == f"{{{_WSDL_NS}}}definitions"


def _local(tag: object) -> str:
    """``{ns}name`` → ``name``."""
    text = str(tag)
    return text.rsplit("}", 1)[-1] if "}" in text else text


def _strip_prefix(value: str) -> str:
    """``tns:GetUser`` → ``GetUser``. Prefixes are document-local, and matching on
    the local name is what lets a message part find its element wherever the WSDL
    chose to declare it."""
    return value.rsplit(":", 1)[-1] if value else ""


def _index_schema(root) -> tuple[dict, dict]:  # type: ignore[no-untyped-def]
    """``({element name: type or inline node}, {complexType name: node})``."""
    elements: dict = {}
    complex_types: dict = {}
    for node in root.iter():
        tag = _local(node.tag)
        name = node.get("name")
        if not name:
            continue
        if tag == "element":
            elements[name] = node
        elif tag in ("complexType", "simpleType"):
            complex_types[name] = node
    return elements, complex_types


def _build_element(  # type: ignore[no-untyped-def]
    node, elements: dict, types: dict, depth: int, leaves: list[str], path: str
) -> str:
    """Render one schema element as XML, collecting the path of every text leaf."""
    from lxml import etree

    if depth > _MAX_DEPTH or node is None:
        return ""
    name = node.get("name") or _strip_prefix(node.get("ref") or "")
    if not name:
        return ""
    here = f"{path}/{name}"

    # A named type: the element's own complexType child, or a reference to one.
    inline = next(
        (c for c in node if _local(c.tag) == "complexType"), None
    )
    type_ref = _strip_prefix(node.get("type") or "")
    complex_node = inline if inline is not None else types.get(type_ref)

    if complex_node is not None and _local(complex_node.tag) == "complexType":
        children: list[str] = []
        for child in complex_node.iter():
            if _local(child.tag) != "element" or child is node:
                continue
            # Only direct-ish descendants; iter() walks the whole subtree, and a
            # nested complexType's own elements are reached by the recursion below.
            if child.getparent() is None:
                continue
            if _closest_complex(child) is not complex_node:
                continue
            children.append(
                _build_element(child, elements, types, depth + 1, leaves, here)
            )
        body = "".join(c for c in children if c)
        if body:
            return f"<{name}>{body}</{name}>"

    # A text leaf.
    leaves.append(here)
    sample = _SAMPLE_BY_XSD.get(_strip_prefix(node.get("type") or "string"), "test")
    escaped = etree.tostring  # noqa: F841 — kept for symmetry; samples are safe text
    return f"<{name}>{sample}</{name}>"


def _closest_complex(node):  # type: ignore[no-untyped-def]
    """The complexType an element belongs to, skipping sequence/all/choice."""
    parent = node.getparent()
    while parent is not None and _local(parent.tag) != "complexType":
        if _local(parent.tag) not in ("sequence", "all", "choice"):
            return None
        parent = parent.getparent()
    return parent


def parse_wsdl(document: str, base_url: str | None = None) -> ImportResult:
    """Turn a WSDL into SOAP operations and injectable inputs."""
    from lxml import etree

    result = ImportResult()
    try:
        root = etree.fromstring(
            document.encode("utf-8", errors="replace"), parser=_parser()
        )
    except Exception as exc:  # noqa: BLE001 — a malformed document is the user's input
        result.warnings.append(f"the WSDL could not be parsed: {type(exc).__name__}: {exc}")
        return result

    if any(
        _local(n.tag) == "import" and n.get("schemaLocation", "").startswith(("http", "//"))
        for n in root.iter()
    ):
        result.warnings.append(
            "the WSDL imports its schema from another URL; types declared there were "
            "not resolved, so those operations import with fewer fields than they have"
        )

    elements, types = _index_schema(root)
    messages = _index_messages(root)
    endpoint, soap_version = _service_endpoint(root, base_url)
    if not endpoint:
        result.warnings.append(
            "the WSDL declares no service address; set the target URL to the SOAP "
            "endpoint so operations have somewhere to go"
        )
        endpoint = (base_url or "").rstrip("/")
    if endpoint:
        # An empty endpoint is not a seed: it would put a blank URL in the scan's
        # surface and, worse, make the dispatcher's "nothing to test" guard pass on
        # a document that yielded nothing.
        result.endpoints.append(endpoint)

    envelope_ns = _SOAP12_ENVELOPE if soap_version == "1.2" else _SOAP11_ENVELOPE
    content_type = (
        "application/soap+xml; charset=utf-8" if soap_version == "1.2"
        else "text/xml; charset=utf-8"
    )

    for port_type in root.iter(f"{{{_WSDL_NS}}}portType"):
        for op in port_type.iter(f"{{{_WSDL_NS}}}operation"):
            name = op.get("name")
            if not name or len(result.operations) >= _MAX_OPERATIONS:
                continue
            input_node = next(
                (c for c in op if _local(c.tag) == "input"), None
            )
            if input_node is None:
                continue
            message = _strip_prefix(input_node.get("message") or "")
            leaves: list[str] = []
            body = _message_body(messages.get(message), elements, types, leaves)
            action = _soap_action(root, name)

            envelope = (
                f'<?xml version="1.0" encoding="UTF-8"?>'
                f'<soap:Envelope xmlns:soap="{envelope_ns}">'
                f"<soap:Body>{body}</soap:Body>"
                f"</soap:Envelope>"
            )
            operation = Operation(
                method="POST",
                path=name,
                url=endpoint,
                content_type=content_type,
                summary=str(op.get("name") or ""),
                # SOAP carries no verb: whether an operation writes is not knowable
                # from the transport, and guessing from the name would either tick
                # every operation as a write or send real ones unasked. Treated as a
                # write so nothing is sent without the operator choosing it.
                mutates=True,
                sample_body=envelope,
            )
            result.operations.append(operation)

            for leaf in leaves:
                template = _template_for(envelope, leaf)
                if template is None:
                    continue
                result.inputs.append(InjectableInput(
                    url=endpoint,
                    method="POST",
                    location=InputLocation.XML_ELEMENT,
                    name=leaf,
                    example_value=_leaf_sample(envelope, leaf),
                    siblings={
                        "__content_type__": content_type,
                        **({"__soap_action__": action} if action is not None else {}),
                    },
                    operation=operation.key,
                    body_template=template,
                ))
    result.count_inputs_per_operation()
    return result


def _index_messages(root) -> dict:  # type: ignore[no-untyped-def]
    return {
        node.get("name"): node
        for node in root.iter(f"{{{_WSDL_NS}}}message")
        if node.get("name")
    }


def _message_body(message, elements: dict, types: dict, leaves: list[str]) -> str:  # type: ignore[no-untyped-def]
    """The XML inside ``<soap:Body>`` for one input message."""
    if message is None:
        return ""
    parts: list[str] = []
    for part in message:
        if _local(part.tag) != "part":
            continue
        element_name = _strip_prefix(part.get("element") or "")
        node = elements.get(element_name)
        if node is not None:
            parts.append(_build_element(node, elements, types, 0, leaves, ""))
            continue
        # rpc/literal: the part is a bare typed value, not an element reference.
        name = part.get("name")
        if name:
            leaves.append(f"/{name}")
            sample = _SAMPLE_BY_XSD.get(_strip_prefix(part.get("type") or "string"), "test")
            parts.append(f"<{name}>{sample}</{name}>")
    return "".join(parts)


def _template_for(envelope: str, leaf: str) -> str | None:
    """``envelope`` with the text of ``leaf``'s element replaced by the placeholder.

    Located by the element name rather than by rebuilding the document: the envelope
    was constructed once, correctly, and substituting into it keeps namespaces and
    ordering exactly as the service expects.
    """
    name = leaf.rsplit("/", 1)[-1]
    opening = f"<{name}>"
    closing = f"</{name}>"
    start = envelope.find(opening)
    if start == -1:
        return None
    start += len(opening)
    end = envelope.find(closing, start)
    if end == -1:
        return None
    return envelope[:start] + VALUE_PLACEHOLDER + envelope[end:]


def _leaf_sample(envelope: str, leaf: str) -> str:
    name = leaf.rsplit("/", 1)[-1]
    start = envelope.find(f"<{name}>")
    if start == -1:
        return "test"
    start += len(name) + 2
    end = envelope.find(f"</{name}>", start)
    return envelope[start:end] if end != -1 else "test"


def _service_endpoint(root, base_url: str | None) -> tuple[str, str]:  # type: ignore[no-untyped-def]
    """``(address, soap version)`` from the service's port, or the caller's URL.

    The operator's URL wins when given: a WSDL routinely carries the address of the
    machine it was generated on, and scanning that instead of the target named in the
    authorization is exactly the mistake the scope gate exists to prevent.
    """
    version = "1.1"
    address = ""
    for node in root.iter():
        tag = str(node.tag)
        if tag == f"{{{_SOAP12}}}address":
            version, address = "1.2", node.get("location") or address
        elif tag == f"{{{_SOAP11}}}address" and not address:
            address = node.get("location") or ""
        elif tag == f"{{{_SOAP12}}}binding":
            version = "1.2"
    if base_url:
        from urllib.parse import urlsplit, urlunsplit

        given = urlsplit(base_url)
        if given.path not in ("", "/"):
            return base_url.rstrip("/"), version
        if address:
            declared = urlsplit(address)
            return urlunsplit(
                (given.scheme, given.netloc, declared.path, "", "")
            ), version
        return base_url.rstrip("/"), version
    return address, version


def _soap_action(root, operation_name: str) -> str | None:  # type: ignore[no-untyped-def]
    """The ``soapAction`` a SOAP 1.1 binding declares for this operation."""
    for binding_op in root.iter(f"{{{_WSDL_NS}}}operation"):
        if binding_op.get("name") != operation_name:
            continue
        for child in binding_op:
            if str(child.tag) in (f"{{{_SOAP11}}}operation", f"{{{_SOAP12}}}operation"):
                action = child.get("soapAction")
                if action is not None:
                    return action
    return None
