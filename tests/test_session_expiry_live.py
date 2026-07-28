"""End-to-end: a token that expires mid-scan is caught, not silently ignored.

Reproduces the exact failure the phase fixes against a real server: a bearer-token
scan whose token stops working partway through. Before this change the scan sailed on
against 401s and reported a clean result; now the SessionKeeper detects the pervasive
401s and the scan records that its session was lost.
"""

from __future__ import annotations

import socket
import threading
import time

import pytest

from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine, SessionKeeper
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import Authorization, ScopeConfig, ScopeManager, ScopeRule


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def expiring_target() -> str:  # type: ignore[misc]
    """A tiny API whose token is honoured under /api/live/* and rejected with 401
    under /api/dead/*. The test walks live paths then dead ones, modelling a token
    that stops working partway through — deterministic, with no dependence on a
    server-side counter that would race with connection setup."""
    uvicorn = pytest.importorskip("uvicorn")
    from fastapi import FastAPI
    from fastapi.responses import JSONResponse

    app = FastAPI()

    @app.get("/api/{path:path}")
    def endpoint(path: str):  # type: ignore[no-untyped-def]
        if path.startswith("dead"):
            return JSONResponse({"error": "token expired"}, status_code=401)
        return JSONResponse({"ok": True, "path": path})

    port = _free_port()
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 15
    while time.time() < deadline and not getattr(server, "started", False):
        time.sleep(0.05)
    assert getattr(server, "started", False)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=10)


def _manager(base: str) -> ScopeManager:
    host, _, port = base.split("//", 1)[1].partition(":")
    import datetime

    manager = ScopeManager(
        ScopeConfig(
            rules=(
                ScopeRule(
                    host=host, schemes=frozenset({"http"}), ports=frozenset({int(port)})
                ),
            )
        )
    )
    manager.restore_authorization(
        Authorization(
            target=host,
            authorized_by="tests",
            authorized_at=datetime.datetime.now(datetime.UTC),
            method="test",
            note="live session-expiry test",
        )
    )
    return manager


async def test_expiring_token_is_detected_mid_scan(expiring_target: str) -> None:
    async with GuardedHttpEngine(
        _manager(expiring_target), headers={"Authorization": "Bearer valid-for-now"}
    ) as engine:
        # A static-token scan gets a keeper with no reauthenticator: it cannot refresh
        # the token, but it must still notice when the token stops working.
        keeper = SessionKeeper(
            Executor(engine), engine, reauthenticator=None, lost_threshold=3
        )
        from scanner.transport import mutate

        # First the token works (live paths), then it stops (dead paths) — the shape
        # of a session dying mid-scan.
        for path in ["live/a", "live/b", "live/c", "dead/d", "dead/e", "dead/f", "dead/g"]:
            inp = InjectableInput(
                url=f"{expiring_target}/api/{path}",
                method="GET",
                location=InputLocation.QUERY,
                name="q",
                example_value="1",
            )
            result = await keeper.send(mutate(inp, "test"))
            assert result.transaction is not None, "probe did not reach the server"

        assert keeper.session_lost, (
            "the expired token went undetected — this is the silent-clean-report bug"
        )
