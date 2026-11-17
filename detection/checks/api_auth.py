"""Flow check: an endpoint the API definition says needs authentication, serving
unauthenticated callers anyway (CWE-306 / OWASP API2 & API5).

The definition is the oracle here, and that is what makes this check possible at all.
Deciding whether a 200 *should* have required a login is guesswork from outside; when
the document says ``security: [{bearerAuth: []}]`` on an operation, the application's
own authors have told us the answer, and we only have to check whether the server
agrees. Nothing is inferred and no payload is sent — the operation's own documented
request goes out twice, once with the scan's credentials and once with none at all.

**How the unauthenticated request is really unauthenticated.** It goes through a
separate prober built on its own engine: a fresh cookie jar, no default headers, no
token — the same construction the IDOR check uses for its second identity. Stripping
headers off a shared client would leave the session cookie jar behind and quietly
test the authenticated path, reporting nothing and looking like a pass.

False positives are controlled by four rules:

  1. Only operations whose definition declares ``security`` are tested. An endpoint
     nobody claimed to protect is not a finding.
  2. The anonymous response must be a substantive 2xx. An empty body, an empty JSON
     collection or a tiny stub is what a correctly-scoped public endpoint returns,
     and is not evidence of exposed data.
  3. It must be the resource, from the application. Not a rate limiter's, CDN's or
     WAF's page; not a sign-in page (authentication working); not the page the host
     serves for every path (an SPA shell, whose client then asks the API and gets a
     401); and not a different kind of document from the one a credentialed caller
     gets (HTML to the anonymous caller where the API answers JSON).
  4. It must reproduce. A single 200 from a flaky gateway is not a finding.

The authenticated request is sent too, purely to describe the finding honestly: when
both identities get the same bytes, the evidence says the anonymous caller saw the
same data as the authenticated one. When they differ, the finding still stands — the
endpoint was declared protected and answered anyway — but the evidence says so rather
than overclaiming.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from scanner.importers import Operation
from scanner.inputs import InjectableInput
from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..cvss import UNAUTHENTICATED_OPERATION
from ..engine import Finding, Severity
from ..responder import catch_all_page, is_application, same_page
from ..signed_in import refusal_in_page, shows_login_form
from .base import FlowCheck

#: Operations probed per scan. A large spec can declare hundreds; this check sends
#: three requests each, so the cap keeps it from dominating the request budget.
_MAX_OPERATIONS = 60

#: Methods that read. Confirming that a *write* is unauthenticated means performing
#: the write — really creating or deleting the row — so write operations are probed
#: only when the scan has opted into destructive checks, alongside login bursting and
#: rate-limit flooding. Without that opt-in an unprotected DELETE is simply not
#: reported, which is a gap we state rather than a risk we take on the operator's
#: behalf.
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: Below this, a 2xx body is a stub — "[]", "{}", "null", a bare status object — not
#: data worth reporting as exposed.
_SUBSTANTIVE_BYTES = 40

_EMPTY_JSON = {"[]", "{}", "null", '""', ""}

_REMEDIATION = (
    "Enforce the authentication the API definition declares, in the application or at "
    "the gateway, and reject unauthenticated requests with 401 before any handler runs. "
    "Verify the check is applied per route rather than per router prefix — this is most "
    "often a route registered outside the authenticated group. If the endpoint really is "
    "public, remove its `security` requirement from the definition so the contract and "
    "the implementation agree."
)


def _is_substantive(body: str) -> bool:
    """Whether a 2xx body carries something worth calling exposed data."""
    stripped = body.strip()
    if stripped in _EMPTY_JSON or len(stripped) < _SUBSTANTIVE_BYTES:
        return False
    try:
        parsed = json.loads(stripped)
    except ValueError:
        return True  # non-JSON of this size: HTML, XML, CSV — substantive enough
    # An empty collection is the correct answer from a properly scoped endpoint.
    if isinstance(parsed, (list, dict)) and not parsed:
        return False
    return True


def _kind(tx: HttpTransaction) -> str:
    """What kind of document this is: json, html, xml or text, from the content type,
    or from the body when the server sent none."""
    ctype = next((v for k, v in tx.response_headers.items() if k.lower() == "content-type"),
                 "").lower()
    for kind in ("json", "html", "xml"):
        if kind in ctype:
            return kind
    head = (tx.text or "").lstrip()[:1]
    if head in ("{", "["):
        return "json"
    if head == "<":
        return "html"
    return "text"


class ApiAuthNotEnforcedCheck(FlowCheck):
    """Probes each operation the definition marks as requiring authentication.

    Constructed with the scan's parsed operations and an anonymous prober; absent
    either, the check is inert (``run`` returns immediately), which is what happens
    on every non-API scan.
    """

    check_id = "api-auth-not-enforced"
    name = "Endpoint documented as authenticated serves anonymous callers"
    cwe = "CWE-306"
    owasp = "API2:2023 Broken Authentication"
    severity = Severity.HIGH
    cvss = UNAUTHENTICATED_OPERATION

    def __init__(
        self,
        operations: list[Operation] | None = None,
        anonymous: Prober | None = None,
        allow_destructive: bool = False,
    ) -> None:
        self._operations = list(operations or [])
        self._anonymous = anonymous
        self._allow_destructive = allow_destructive
        self._shells: dict[str, HttpTransaction | None] = {}

    async def run(
        self, inputs: list[InjectableInput], endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del inputs, endpoints  # the definition, not the crawl, defines this surface
        if self._anonymous is None or not self._operations:
            return []
        findings: list[Finding] = []
        probed = 0
        self._shells = {}
        for op in self._operations:
            if not op.auth or not op.url:
                continue
            if op.method.upper() not in _SAFE_METHODS and not self._allow_destructive:
                continue  # confirming an unauthenticated write means performing it
            if probed >= _MAX_OPERATIONS:
                break
            probed += 1
            finding = await self._probe(op, prober)
            if finding is not None:
                findings.append(finding)
        return findings

    async def _probe(self, op: Operation, prober: Prober) -> Finding | None:
        anonymous = self._anonymous
        assert anonymous is not None  # guarded by run()

        first = await anonymous.send(self._request(op, "api-auth-anon"))
        if not first.ok or first.transaction is None:
            return None
        tx = first.transaction
        if not is_application(tx) or not (200 <= tx.status_code < 300):
            return None
        if not _is_substantive(tx.text) or shows_login_form(tx) or refusal_in_page(tx):
            # A stub, the sign-in page, or a 200 that refuses in words: authentication
            # working.
            return None
        shell = await self._catch_all(op.url, anonymous)
        if shell is not None and same_page(tx, shell):
            return None  # the page this host serves for every path, not the resource

        # Rule 3: it must reproduce. One 200 from a flaky gateway is not a finding.
        second = await anonymous.send(self._request(op, "api-auth-anon-verify"))
        if not second.ok or second.transaction is None:
            return None
        if not (200 <= second.transaction.status_code < 300):
            return None
        if not is_application(second.transaction):
            return None

        # Describe it honestly: did the anonymous caller see what a credentialed one
        # sees? Failure here never suppresses the finding — the declared requirement
        # went unenforced either way.
        authed = await prober.send(self._request(op, "api-auth-authenticated"))
        authed_tx = authed.transaction if authed.ok else None
        if (authed_tx is not None and is_application(authed_tx)
                and 200 <= authed_tx.status_code < 300 and _kind(authed_tx) != _kind(tx)):
            # The credentialed caller gets JSON and the anonymous one HTML (or the other
            # way about): they were answered by different things, and the anonymous
            # caller did not get the resource.
            return None
        same_as_authenticated = (
            authed_tx is not None
            and 200 <= authed_tx.status_code < 300
            and authed_tx.text.strip() == tx.text.strip()
        )

        return Finding(
            check_id=self.check_id,
            title=f"{op.method} {op.path} is documented as authenticated but served anonymously",
            severity=self.severity,
            confidence=0.9 if same_as_authenticated else 0.75,
            cwe=self.cwe,
            owasp=self.owasp,
            target_url=op.url,
            method=op.method,
            evidence={
                "operation": op.key,
                "declared_auth": list(op.auth),
                "anonymous_status": tx.status_code,
                "anonymous_body_bytes": len(tx.text),
                "anonymous_content": _kind(tx),
                "authenticated_status": (
                    authed_tx.status_code if authed_tx is not None else None
                ),
                "same_response_as_authenticated": same_as_authenticated,
                "note": (
                    "The API definition declares this operation requires "
                    f"{', '.join(op.auth)}. A request carrying no credentials — no token, "
                    f"no cookie, no API key — returned {tx.status_code} with "
                    f"{len(tx.text)} bytes, twice."
                    + (
                        " The response was byte-identical to the authenticated one, so an "
                        "anonymous caller sees exactly what a logged-in one does."
                        if same_as_authenticated
                        else " The response differed from the authenticated one; the "
                        "endpoint is reachable without credentials regardless of whether "
                        "the data is the same."
                    )
                ),
                # No replay marker: re-verification replays through the scan's own,
                # credentialed prober, so a replayed 200 would prove nothing about an
                # anonymous caller. The two credential-free requests above are the proof.
            },
            remediation=_REMEDIATION,
            transaction=tx,
            verified=True,
        )

    async def _catch_all(self, url: str, anonymous: Prober) -> HttpTransaction | None:
        host = urlsplit(url).netloc
        if host not in self._shells:
            self._shells[host] = await catch_all_page(url, anonymous)
        return self._shells[host]

    @staticmethod
    def _request(op: Operation, marker: str) -> ProbeRequest:
        """The operation's own documented request — no payload, no mutation.

        Sample values already stand in for path parameters (the importer filled them),
        so this is the request the definition describes, which is the only thing that
        makes an unauthenticated 200 meaningful.
        """
        return ProbeRequest(method=op.method, url=op.url, marker=marker)
