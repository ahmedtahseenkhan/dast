"""IDOR/BOLA multi-identity differential, and DOM-XSS via a fake renderer."""

from __future__ import annotations

from detection.checks import DomXssCheck, IdorCheck
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeResult

ID_INPUT = InjectableInput(
    url="https://app/account", method="GET", location=InputLocation.QUERY,
    name="id", example_value="5",
)

# A small object store: ids 5 and 6 hold distinct private data; others 404.
_DB = {"5": "alice private balance 1000 ssn 111 " * 4, "6": "bob private balance 22 ssn 999 " * 4}


def _val(probe) -> str:
    if probe.params:
        return next(iter(probe.params.values()), "")
    if probe.data:
        return next(iter(probe.data.values()), "")
    return ""


def _tx(text, status=200):
    return HttpTransaction("GET", "https://app/account", status, {}, text, 1.0)


class _ObjectApp:
    """Serves object data by id — with or without enforcing ownership."""

    def __init__(self, *, enforce: bool, owner_id: str | None = None) -> None:
        self._enforce = enforce
        self._owner = owner_id

    async def send(self, probe) -> ProbeResult:
        v = _val(probe)
        if self._enforce and self._owner is not None and v != self._owner:
            return ProbeResult(probe, _tx("403 forbidden", status=403))
        if v in _DB:
            return ProbeResult(probe, _tx(_DB[v]))
        return ProbeResult(probe, _tx("not found", status=404))


class _PublicApp:
    async def send(self, probe) -> ProbeResult:
        return ProbeResult(probe, _tx("public homepage content " * 8))


async def test_bola_detected_when_second_identity_reads_object() -> None:
    primary = _ObjectApp(enforce=False)          # A sees id=5
    secondary = _ObjectApp(enforce=False)        # B also sees id=5 (broken authz)
    findings = await IdorCheck(secondary).run([ID_INPUT], [], primary)
    assert findings and findings[0].check_id == "idor-bola"
    assert findings[0].severity == "high"


async def test_no_bola_when_authorization_enforced() -> None:
    primary = _ObjectApp(enforce=False)
    secondary = _ObjectApp(enforce=True, owner_id="6")  # B may only see its own id=6
    assert await IdorCheck(secondary).run([ID_INPUT], [], primary) == []


async def test_public_endpoint_not_flagged() -> None:
    # Same content for every id (incl. the random control) → public, not IDOR.
    assert await IdorCheck(_PublicApp()).run([ID_INPUT], [], _PublicApp()) == []


async def test_idor_noop_without_second_identity() -> None:
    assert await IdorCheck(None).run([ID_INPUT], [], _ObjectApp(enforce=False)) == []


class _SignInRequired:
    """A caller with no credentials: the app sends it to sign in."""

    async def send(self, probe) -> ProbeResult:
        return ProbeResult(probe, _tx("please sign in to continue", status=401))


async def test_public_object_not_flagged_when_anonymous_reads_it_too() -> None:
    # A catalogue entry: both identities read object 5, a random id 404s (so the
    # random-id control passes), and a visitor with no credentials reads it as well.
    # Anyone may read it — public by design, not a broken authorization.
    anyone = _ObjectApp(enforce=False)
    findings = await IdorCheck(_ObjectApp(enforce=False), anonymous=anyone).run(
        [ID_INPUT], [], _ObjectApp(enforce=False))
    assert findings == []


async def test_bola_still_reported_when_anonymous_is_refused() -> None:
    findings = await IdorCheck(_ObjectApp(enforce=False), anonymous=_SignInRequired()).run(
        [ID_INPUT], [], _ObjectApp(enforce=False))
    assert findings and findings[0].check_id == "idor-bola"
    assert findings[0].evidence["anonymous_caller"] == "refused or different (HTTP 401)"


# ------------------------------------------------------------------- DOM XSS
class _FakeRenderer:
    """Fires the sentinel only for fragment-injected payloads (a hash-sink app)."""

    def __init__(self, *, vulnerable: bool) -> None:
        self._vuln = vulnerable

    async def probe(self, url: str, sentinel: str) -> bool:
        return self._vuln and "#" in url and sentinel in url


async def test_dom_xss_detected_via_fragment() -> None:
    findings = await DomXssCheck(_FakeRenderer(vulnerable=True)).run(
        [], ["https://app/page"], prober=None
    )
    assert findings and findings[0].check_id == "dom-xss"
    assert findings[0].location == "fragment"


async def test_dom_xss_quiet_when_safe() -> None:
    findings = await DomXssCheck(_FakeRenderer(vulnerable=False)).run(
        [], ["https://app/page"], prober=None
    )
    assert findings == []


async def test_dom_xss_noop_without_renderer() -> None:
    assert await DomXssCheck(None).run([], ["https://app/page"], prober=None) == []
