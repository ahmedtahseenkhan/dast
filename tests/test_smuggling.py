"""Raw-socket HTTP sender + request-smuggling timing classifier."""

from __future__ import annotations

import socket
import threading

import pytest

from scanner.raw_http import send_raw
from scanner.scope import AuditLog, ScopeConfig, ScopeError, ScopeManager, ScopeRule
from scanner.smuggling import smuggling_verdicts


def _scope(port: int) -> ScopeManager:
    scope = ScopeManager(
        ScopeConfig(rules=(ScopeRule(
            host="127.0.0.1", schemes=frozenset({"http"}), ports=frozenset({port}),
        ),)),
        audit=AuditLog(),
    )
    scope.authorize("127.0.0.1", authorized_by="test")
    return scope


class _TcpServer:
    """A minimal TCP server; `hang=True` accepts but never replies."""

    def __init__(self, *, hang: bool) -> None:
        self._hang = hang
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._conns: list[socket.socket] = []
        self._t = threading.Thread(target=self._serve, daemon=True)
        self._t.start()

    def _serve(self) -> None:
        self._sock.settimeout(0.3)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, OSError):
                continue
            self._conns.append(conn)
            try:
                conn.recv(4096)
                if not self._hang:
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
                    conn.close()
                # hang=True: hold the connection open, send nothing.
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        for c in self._conns:
            try:
                c.close()
            except OSError:
                pass
        self._t.join(timeout=3)
        self._sock.close()


# --------------------------------------------------------- raw sender
async def test_send_raw_fast_response() -> None:
    srv = _TcpServer(hang=False)
    try:
        resp = await send_raw(
            _scope(srv.port), "127.0.0.1", srv.port,
            use_tls=False, raw_request=b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", read_timeout=3,
        )
        assert resp.ok and not resp.timed_out
        assert b"200 OK" in resp.data
    finally:
        srv.close()


async def test_send_raw_hang_times_out() -> None:
    srv = _TcpServer(hang=True)
    try:
        resp = await send_raw(
            _scope(srv.port), "127.0.0.1", srv.port,
            use_tls=False, raw_request=b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", read_timeout=1,
        )
        assert resp.ok and resp.timed_out  # peer accepted but never answered
        assert resp.elapsed_ms >= 900
    finally:
        srv.close()


async def test_send_raw_is_scope_guarded() -> None:
    with pytest.raises(ScopeError):
        await send_raw(
            _scope(9), "evil.example", 80,
            use_tls=False, raw_request=b"GET / HTTP/1.1\r\n\r\n",
        )


# --------------------------------------------------------- classifier
def test_verdict_flags_a_hung_probe() -> None:
    verdicts = smuggling_verdicts(50.0, [("CL.TE", 8000.0, True), ("TE.CL", 60.0, False)])
    assert len(verdicts) == 1
    assert verdicts[0][0] == "CL.TE" and "hung" in verdicts[0][1]


def test_verdict_flags_a_large_delay() -> None:
    verdicts = smuggling_verdicts(100.0, [("TE.CL", 6200.0, False)])
    assert verdicts and verdicts[0][0] == "TE.CL"


def test_verdict_quiet_when_all_prompt() -> None:
    assert smuggling_verdicts(100.0, [("CL.TE", 140.0, False), ("TE.CL", 130.0, False)]) == []


def test_verdict_ignores_hang_not_slower_than_baseline() -> None:
    # A baseline that itself hangs shouldn't make a same-speed probe a finding.
    assert smuggling_verdicts(9000.0, [("CL.TE", 8000.0, True)]) == []


# --------------------------------------------------------- destructive gating
async def test_smuggling_off_unless_opted_in() -> None:
    from api.state import AppState

    st = AppState(audit_path=None)
    st.set_scope_config(
        ScopeConfig(rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),))
    )
    st.authorize("app.example.com", authorized_by="t", method="test")

    # Default scan: destructive off → no smuggling probing at all (no network touched).
    rec = st.create_scan("https://app.example.com/")
    assert await st._smuggling_findings(rec) == []

    # Even opted in, an inactive (passive) scan does not run it.
    rec2 = st.create_scan("https://app.example.com/", active=False, allow_destructive=True)
    assert await st._smuggling_findings(rec2) == []
