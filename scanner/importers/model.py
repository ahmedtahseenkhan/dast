"""What an imported API definition yields, independent of the format it came in.

Every importer (OpenAPI, Postman, HAR) produces the same three things:

* :class:`~scanner.inputs.InjectableInput` objects — the attack surface the
  detection layer fuzzes. This is what the scan actually tests.
* :class:`Operation` records — one per endpoint the document declares, carrying the
  metadata a *person* needs to decide what to scan: the method, the templated path,
  whether it writes, which auth it requires. The scan does not need these; the
  operator does, and so does the coverage report afterwards.
* :class:`AuthScheme` records — the authentication the document says its endpoints
  require, so the operator is asked for the credentials the API actually wants
  instead of guessing. **Names and types only.** A definition describes *how* to
  authenticate; it has no business carrying live credentials, and we do not lift
  them out of one even when it does (a Postman collection with a filled-in token is
  the common case — see ``scanner/importers/postman.py``).

Parsing only — no network, no secrets. These objects cross into the API layer and
are rendered in the UI, so everything here must be safe to show an operator.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from scanner.inputs import InjectableInput

#: Methods that change server state. They are real writes against a real API, so the
#: UI leaves them unselected and the operator opts in per endpoint.
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@dataclass(frozen=True)
class AuthScheme:
    """An authentication scheme a definition declares.

    ``type`` is normalised across formats to one of: ``basic``, ``bearer``,
    ``apikey``, ``oauth2``, ``digest``, ``openidconnect``, ``unknown`` — so the UI
    can map a scheme onto the auth mode that satisfies it without knowing whether it
    came from an OpenAPI ``securitySchemes`` block or a Postman ``auth`` block.
    """

    name: str
    type: str
    location: str | None = None      # apikey: header | query | cookie
    parameter: str | None = None     # apikey: the header/param/cookie name
    token_url: str | None = None     # oauth2: the token endpoint, when declared
    scopes: tuple[str, ...] = ()
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "type": self.type,
            "location": self.location,
            "parameter": self.parameter,
            "token_url": self.token_url,
            "scopes": list(self.scopes),
            "description": self.description,
        }


@dataclass(frozen=True)
class Operation:
    """One endpoint a definition declares.

    ``key`` (``"GET /users/{id}"``) is the identity used to select endpoints for a
    scan and to attribute inputs back to the operation they came from, so it must be
    stable across re-parses of the same document — hence the *templated* path, not
    the sample-filled URL.
    """

    method: str
    path: str
    url: str = ""                    # sample-filled absolute URL, for display
    content_type: str | None = None
    auth: tuple[str, ...] = ()       # AuthScheme names this operation requires
    deprecated: bool = False
    summary: str = ""
    input_count: int = 0
    #: Body fields the document marks ``readOnly`` — may appear in a response, must
    #: not be sent in a request — mapped to a value of the declared type. A server
    #: that accepts one is letting clients write a field its own contract forbids.
    read_only: tuple[tuple[str, str], ...] = ()
    #: The document's own grouping for this operation. A team that tags a route
    #: "admin" or "internal" has said what it is for in a way its *path* often does
    #: not — ``/v2/tenants/{id}/billing`` looks ordinary and is not.
    tags: tuple[str, ...] = ()
    #: Set only where the HTTP method cannot say whether this operation writes —
    #: GraphQL, where a query and a mutation are both POSTs to the same URL.
    mutates: bool | None = None
    #: A request body that exercises this operation, for transports where the
    #: method alone cannot produce one. GraphQL: the query document. Without it
    #: the coverage pass can only send a GET, and a POST-only API would report
    #: nothing as reachable while its operations were in fact tested.
    sample_body: str | None = None

    @property
    def key(self) -> str:
        return f"{self.method.upper()} {self.path}"

    @property
    def writes(self) -> bool:
        """Whether running this operation changes server state.

        The HTTP method answers this for REST. It cannot for GraphQL, where every
        operation is a ``POST`` to one URL and the difference between reading and
        writing is whether it is a query or a mutation — so a transport that knows
        better sets ``mutates`` and this defers to it. Getting this wrong in the
        permissive direction would tick every GraphQL query as a write in the UI;
        getting it wrong the other way would send mutations unasked.
        """
        if self.mutates is not None:
            return self.mutates
        return self.method.upper() in WRITE_METHODS

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "method": self.method.upper(),
            "path": self.path,
            "url": self.url,
            "content_type": self.content_type,
            "auth": list(self.auth),
            "deprecated": self.deprecated,
            "summary": self.summary,
            "inputs": self.input_count,
            "writes": self.writes,
            "read_only": [name for name, _ in self.read_only],
            "tags": list(self.tags),
        }


@dataclass
class ImportResult:
    """The full product of parsing one definition.

    ``endpoints`` stays a plain list of URLs because that is what the crawler and the
    mobile backend importer consume as seeds; ``operations`` is the richer view of
    the same surface and may describe endpoints (writes) that are not seeded.
    """

    inputs: list[InjectableInput] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    operations: list[Operation] = field(default_factory=list)
    auth_schemes: list[AuthScheme] = field(default_factory=list)
    #: Things the operator should know about this parse: a construct we skipped, a
    #: cap we hit. Surfaced next to the endpoint list — never raised, because a
    #: partially-understood definition is still worth scanning.
    warnings: list[str] = field(default_factory=list)
    #: For GraphQL only: ``{"query_type": str, "types": {name: [(field, type)]}}``.
    #: The depth check needs a cycle the schema actually declares, and re-parsing the
    #: document inside the check would mean carrying the raw schema there instead —
    #: the same information, further from where it was understood.
    graphql_schema: dict | None = None

    def count_inputs_per_operation(self) -> None:
        """Fill each operation's ``input_count`` from the inputs attributed to it.

        Done once at the end of a parse rather than incrementally, so importers can
        append inputs freely (and dedup them) without maintaining a counter.
        """
        counts: dict[str, int] = {}
        for inp in self.inputs:
            if inp.operation:
                counts[inp.operation] = counts.get(inp.operation, 0) + 1
        if not counts:
            return
        self.operations = [
            Operation(
                method=op.method, path=op.path, url=op.url, content_type=op.content_type,
                auth=op.auth, deprecated=op.deprecated, summary=op.summary,
                input_count=counts.get(op.key, 0), read_only=op.read_only, tags=op.tags,
                mutates=op.mutates, sample_body=op.sample_body,
            )
            for op in self.operations
        ]
