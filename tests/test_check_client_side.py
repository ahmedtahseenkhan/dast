"""Phase-4 client-side checks: sensitive data in client storage (#74) and
postMessage origin validation (#76). Tested with a fake renderer, so no browser is
needed — same approach as the DOM-XSS test."""

from __future__ import annotations

from detection.checks import ClientStorageCheck, PostMessageCheck

PAGE = "https://app.example.com/app"


class _FakeRenderer:
    def __init__(self, storage=None, pm_fires: bool = False) -> None:
        self._storage = storage or {}
        self._pm_fires = pm_fires

    async def read_storage(self, url: str) -> dict[str, str]:
        return dict(self._storage)

    async def probe_postmessage(self, url: str, sentinel: str) -> bool:
        return self._pm_fires


# ------------------------------------------------------------- #74 client storage
async def test_secret_in_local_storage_flagged() -> None:
    renderer = _FakeRenderer(
        storage={
            "local:authToken": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.aGVsbG8sc2ln",  # JWT
            "local:theme": "dark",
        }
    )
    fs = await ClientStorageCheck(renderer).run([], [PAGE], prober=None)
    assert len(fs) >= 1
    assert fs[0].check_id == "sensitive-data-in-client-storage"


async def test_aws_key_in_session_storage_flagged() -> None:
    renderer = _FakeRenderer(storage={"session:cfg": "key=AKIAIOSFODNN7EXAMPLE more"})
    fs = await ClientStorageCheck(renderer).run([], [PAGE], prober=None)
    assert any(f.check_id == "sensitive-data-in-client-storage" for f in fs)


async def test_benign_storage_not_flagged() -> None:
    renderer = _FakeRenderer(storage={"local:theme": "dark", "local:lang": "en"})
    fs = await ClientStorageCheck(renderer).run([], [PAGE], prober=None)
    assert fs == []


async def test_client_storage_noop_without_renderer() -> None:
    assert await ClientStorageCheck(None).run([], [PAGE], prober=None) == []


# ------------------------------------------------------------- #76 postMessage
async def test_postmessage_unsafe_handler_flagged() -> None:
    fs = await PostMessageCheck(_FakeRenderer(pm_fires=True)).run([], [PAGE], prober=None)
    assert len(fs) == 1
    assert fs[0].check_id == "postmessage-no-origin-validation"


async def test_postmessage_safe_handler_not_flagged() -> None:
    fs = await PostMessageCheck(_FakeRenderer(pm_fires=False)).run([], [PAGE], prober=None)
    assert fs == []


async def test_postmessage_noop_without_renderer() -> None:
    assert await PostMessageCheck(None).run([], [PAGE], prober=None) == []
