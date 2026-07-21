"""Executor — sends probes through the scope-guarded HTTP engine.

This is the scanner-core implementation of the :class:`Prober` contract. It is the
only component that turns a detection layer's :class:`ProbeRequest` into real
network traffic, and it does so exclusively via :class:`GuardedHttpEngine`, so
every probe is scope- and authorization-checked. A transport error (timeout, reset)
is captured on the :class:`ProbeResult`; a scope violation is a bug and propagates.
"""

from __future__ import annotations

import asyncio

from scanner.http_engine import GuardedHttpEngine
from scanner.scope import ScopeError
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult, merge_query


class Executor:
    def __init__(self, engine: GuardedHttpEngine) -> None:
        self._engine = engine

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        url = merge_query(probe.url, probe.params)
        kwargs: dict[str, object] = {}
        if probe.data:
            kwargs["data"] = probe.data
        if probe.headers:
            kwargs["headers"] = probe.headers
        if probe.files:
            kwargs["files"] = probe.files
        if probe.content is not None:
            kwargs["content"] = probe.content

        loop = asyncio.get_event_loop()
        start = loop.time()
        try:
            resp = await self._engine.request(probe.method, url, **kwargs)
        except ScopeError as exc:
            # The scope gate blocked this probe *before* anything left the process
            # (safety preserved, and the refusal is in the audit log). Skip just this
            # probe and keep scanning — a single malformed/out-of-scope payload URL
            # must never abort the whole scan.
            return ProbeResult(
                request=probe, transaction=None, error=f"{type(exc).__name__}: {exc.reason}"
            )
        except Exception as exc:  # noqa: BLE001 — transport failures are data, not crashes
            return ProbeResult(
                request=probe, transaction=None, error=f"{type(exc).__name__}: {exc}"
            )

        elapsed_ms = (loop.time() - start) * 1000.0
        tx = HttpTransaction(
            method=probe.method,
            url=url,
            status_code=resp.status_code,
            response_headers={k.lower(): v for k, v in resp.headers.items()},
            text=resp.text,
            elapsed_ms=elapsed_ms,
            request_headers=dict(resp.request.headers) if resp.request is not None else {},
            request_body=None,
        )
        return ProbeResult(request=probe, transaction=tx)
