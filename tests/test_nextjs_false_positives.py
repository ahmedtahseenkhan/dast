"""What a local Next.js app (the Social Scheduling SaaS, 2026-11-17) was wrongly said to have.

Its owner checked the 40 findings against the code and the running app: none of the 8
High or 2 Medium findings held. Each class is reproduced here from the app's own
responses (the class tests for CSRF and the Host check sit with those checks):

* seven "vertical privilege escalation" Highs: both identities were shown the same
  refusal, "Only owners and admins can manage the team.", with status 200;
* the dev server's live-reload socket, /_next/webpack-hmr, reported as cross-site
  WebSocket hijacking (High) and cleartext ws:// (Medium);
* the Auth.js session cookie, an encrypted JWE, reported as a "Python pickle";
* and the one it missed: ``X-Powered-By: Next.js``.
"""

from __future__ import annotations

from detection.checks import AuthorizationBypassCheck, VerticalPrivEscCheck
from detection.checks.deserialization import DeserializationCheck
from detection.checks.idor import IdorCheck
from detection.checks.info_disclosure import ServerBannerCheck
from detection.signed_in import refusal_in_page
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

APP = "http://localhost:3810"

#: The settings page as the app renders it for anyone but an owner or admin: the
#: layout (navigation, the Sign-out form), the refusal, then the RSC payload, which
#: names the same routes again.
_REFUSED = (
    '<!DOCTYPE html><html lang="en"><body><aside><a href="/clients">Clients</a>'
    '<a href="/settings">Settings</a><a href="/settings/members">Team</a>'
    '<a href="/settings/billing">Billing</a><a href="/settings/api-keys">API keys</a>'
    "<span>CLIENT_REVIEWER</span><span>Demo Agency</span></aside>"
    '<main><p class="text-sm text-neutral-500">Only owners and admins can manage the '
    "team.</p></main>"
    '<script>self.__next_f.push([1,"28:[\\"$\\",\\"div\\",null,{\\"className\\":'
    '\\"flex min-h-screen\\"}]"])</script></body></html>'
) + " " * 2000


def _tx(url: str, body: str, status: int = 200) -> HttpTransaction:
    return HttpTransaction("GET", url, status, {"content-type": "text/html"}, body, 1.0)


class _Refuses:
    """Every identity gets the refusal page, with status 200, on /settings/*."""

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if "/settings" in probe.url or "/members" in probe.url:
            return ProbeResult(probe, _tx(probe.url, _REFUSED))
        return ProbeResult(probe, _tx(probe.url, "<html>not found</html>", 404))


def test_the_refusal_is_read_as_one() -> None:
    assert refusal_in_page(_tx(APP + "/settings/members", _REFUSED)) == "Only owners and admins can"
    # The words must be on the page, not only in a script.
    in_script = '<p>Team</p><script>"Only owners and admins can manage the team."</script>'
    assert refusal_in_page(_tx(APP + "/settings", in_script)) is None


async def test_two_refusals_are_not_a_privilege_escalation() -> None:
    endpoints = [f"{APP}/settings{p}" for p in ("", "/api-keys", "/audit", "/billing",
                                                 "/members", "/sso", "/webhooks")]
    check = VerticalPrivEscCheck(secondary=_Refuses())
    assert await check.run([], endpoints, _Refuses()) == []


async def test_a_bypass_variant_that_is_refused_in_words_is_no_bypass() -> None:
    class _Denies:
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            plain = probe.url.rstrip("/").endswith("/settings/members") and probe.method == "GET"
            if plain and not probe.url.endswith("/"):
                return ProbeResult(probe, _tx(probe.url, "forbidden", 403))
            if "/settings/members" in probe.url:
                return ProbeResult(probe, _tx(probe.url, _REFUSED))
            return ProbeResult(probe, _tx(probe.url, "<html>not found</html>", 404))

    assert await AuthorizationBypassCheck().run([], [APP + "/settings/members"], _Denies()) == []


async def test_idor_is_not_two_identities_being_turned_away() -> None:
    """A real member id is refused to both identities, in words, with a 200; an id that
    does not exist is a 404. The control then "differs", and two refusals read as the
    second identity reading the first one's object."""

    class _RefusesMember:
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            if (probe.params or {}).get("id") == "7" or probe.url.endswith("id=7"):
                return ProbeResult(probe, _tx(probe.url, _REFUSED))
            return ProbeResult(probe, _tx(probe.url, "<html>no such member</html>", 404))

    inp = InjectableInput(url=APP + "/members", method="GET", location=InputLocation.QUERY,
                          name="id", example_value="7")
    assert await IdorCheck(secondary=_RefusesMember()).run([inp], [], _RefusesMember()) == []


# ------------------------------------------------------------ the dev server's socket
async def test_the_live_reload_socket_is_not_the_application() -> None:
    from api.state import AppState
    from scanner.scope import ScopeConfig, ScopeRule

    state = AppState(audit_path=None)
    state.scope.set_config(ScopeConfig(rules=(
        ScopeRule(host="localhost", schemes=frozenset({"http"}), ports=frozenset({3810})),)))
    state.scope.authorize("localhost", authorized_by="tester@corp")
    record = state.create_scan(APP + "/")
    record.discovered_websockets = [f"ws://localhost:3810/_next/webpack-hmr?id={i}"
                                    for i in range(3)]
    assert await state._websocket_findings(record) == []
    warning = next(w for w in state.coverage_warnings(record) if "live-reload" in w)
    assert "Next.js development server (ws://localhost:3810/_next/webpack-hmr)" in warning
    # An application socket on the same host is still checked.
    record.discovered_websockets.append("ws://localhost:3810/api/realtime")
    ids = {f.check_id for f in await state._websocket_findings(record)}
    assert "websocket-cleartext" in ids


# ------------------------------------------------------------------- the session JWE
def test_an_encrypted_session_token_is_not_a_pickle() -> None:
    # The shape of the Auth.js cookie the app set: a JWE whose random ciphertext
    # happens to contain "gAK" followed by base64, as long tokens often do.
    jwe = ("eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwia2lkIjoiUm9Ra0ZVTWkifQ.."
           "Xq3vZ1wgAKm7RsT9pLx0Qa.kQ2gANb8yVtR0cW1zgAS4mJpQrLs9TuV.Zx8wq")
    tx = HttpTransaction("GET", APP + "/settings/webhooks", 200,
                         {"set-cookie": f"authjs.session-token={jwe}; Path=/; HttpOnly"},
                         "", 1.0)
    assert DeserializationCheck().inspect(tx) == []
    pickle = HttpTransaction("GET", APP + "/", 200,
                             {"set-cookie": "s=gAJ9cQBYAwAAAGZvb3EBWAMAAABiYXJxAnMu; Path=/"},
                             "", 1.0)
    assert [f.evidence["serialization_format"] for f in DeserializationCheck().inspect(pickle)
            ] == ["Python pickle"]


# ------------------------------------------------------------- the header it missed
def test_x_powered_by_without_a_version_is_noted() -> None:
    tx = HttpTransaction("GET", APP + "/", 200, {"x-powered-by": "Next.js"}, "", 1.0)
    (note,) = ServerBannerCheck().inspect(tx)
    assert note.title == "Technology disclosed in response headers"
    assert str(note.severity) == "info" and note.kind == "note"
    assert note.evidence["headers"] == {"x-powered-by": "Next.js"}
    assert "poweredByHeader: false" in note.remediation
    bare_server = HttpTransaction("GET", APP + "/", 200, {"server": "nginx"}, "", 1.0)
    assert ServerBannerCheck().inspect(bare_server) == []
