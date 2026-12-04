"""The discovery workspace (api/discovery.py).

  GET  /discovery                      settings, the last run, every host ranked
  PUT  /discovery/settings             seeds, exclusions, saved targets' domains, and
                                       whether authorized hosts' home pages are fetched
  POST /discovery/run                  start a run in the background
  POST /discovery/hosts/{host}/status  ignore a host, or bring it back
  GET  /discovery.csv                  the ranked list as CSV

Writes are operator work (the default for non-GET routes). Turning a host into a target
goes through the usual target creation, with its attestation: discovery never scans.
"""

from __future__ import annotations

import asyncio
import csv
import io
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from . import discovery, related_hosts

router = APIRouter()


def _m():  # type: ignore[no-untyped-def]
    from . import main

    return main


class DiscoverySettingsIn(BaseModel):
    seeds: list[str] = Field(default_factory=list, max_length=200,
                             description="Registrable domains to look up, e.g. example.com.")
    exclusions: list[str] = Field(default_factory=list, max_length=500,
                                  description="Hosts or patterns to skip, e.g. *.dev.example.com.")
    include_targets: bool = Field(
        default=True, description="Also look up the domains of saved targets and scanned hosts.")
    check_authorized: bool = Field(
        default=True, description="Fetch the home page of each discovered host already "
                                  "authorized for scanning, once per run, to rank it. "
                                  "Hosts nobody authorized are never sent anything.")


class HostStatusIn(BaseModel):
    status: Literal["new", "ignored"]
    note: str = Field(default="", max_length=1000)


def _hosts(request: Request) -> list[dict[str, Any]]:
    m = _m()
    caller = m._caller(request)
    return discovery.ranked(m.state, m._visible_scan_rows(caller), now=datetime.now(UTC))


@router.get("/discovery")
async def get_discovery(request: Request) -> dict[str, Any]:
    m = _m()
    task = getattr(m.state, "_discovery_task", None)
    run = discovery.run_status(m.state)
    if run and run.get("state") == "running" and (task is None or task.done()):
        run = {**run, "state": "interrupted"}  # the process that ran it went away
    return {
        "settings": discovery.settings(m.state),
        "certificate_logs": related_hosts.lookup_setting(m.state)["enabled"],
        "roots": discovery.roots(m.state),
        "run": run,
        "hosts": _hosts(request),
    }


@router.put("/discovery/settings")
async def put_discovery_settings(payload: DiscoverySettingsIn, request: Request) -> dict:
    m = _m()
    caller = m._caller(request)
    return discovery.save_settings(m.state, seeds=payload.seeds, exclusions=payload.exclusions,
                                   include_targets=payload.include_targets,
                                   check_authorized=payload.check_authorized,
                                   actor=caller["id"])


@router.post("/discovery/run", status_code=202)
async def start_discovery(request: Request) -> dict[str, Any]:
    m = _m()
    caller = m._caller(request)
    task = getattr(m.state, "_discovery_task", None)
    if task is not None and not task.done():
        raise HTTPException(status_code=409, detail="a discovery run is already going")
    if not discovery.roots(m.state):
        raise HTTPException(status_code=422, detail="nothing to look up: add a seed domain, "
                                                    "or save a target first")
    m.state._discovery_task = asyncio.create_task(discovery.run(m.state, actor=caller["id"]))
    await asyncio.sleep(0)  # let it record "running"
    return {"started": True, "roots": discovery.roots(m.state)}


@router.post("/discovery/hosts/{host}/status")
async def set_host_status(host: str, payload: HostStatusIn, request: Request) -> dict:
    m = _m()
    caller = m._caller(request)
    row = m.state.repo.set_discovered_status(host.lower(), payload.status, payload.note.strip(),
                                             caller["id"])
    if row is None:
        raise HTTPException(status_code=404, detail="no such discovered host")
    m.state.audit.record("discovery.host_status", actor=caller["id"], target=host,
                         status=payload.status)
    return row


@router.get("/discovery.csv")
async def discovery_csv(request: Request) -> Response:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["host", "score", "band", "status", "target", "addresses", "cname",
                     "sources", "first_seen", "last_seen", "last_scanned", "answer_status",
                     "answer_title", "answer_server", "reasons"])
    for h in _hosts(request):
        answer = h.get("answer") or {}
        writer.writerow([
            h["host"], h["score"], h["band"], h["status"], "yes" if h["is_target"] else "no",
            " ".join(h["addresses"]), " ".join(h["cname"]), " ".join(h["sources"]),
            h["first_seen"].isoformat() if h["first_seen"] else "",
            h["last_seen"].isoformat() if h["last_seen"] else "",
            h["last_scanned"].isoformat() if h["last_scanned"] else "",
            answer.get("status", "") if answer.get("answered") else
            ("no answer" if answer else ""),
            answer.get("title", ""), answer.get("server", ""),
            " ".join(h["reasons"]),
        ])
    return Response(content=out.getvalue(), media_type="text/csv", headers={
        "Content-Disposition": 'attachment; filename="novascan-discovery.csv"'})
