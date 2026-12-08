"""The discovery workspace (api/discovery.py).

  GET  /discovery                      settings, the last run, every host ranked
  PUT  /discovery/settings             seeds, exclusions, saved targets' domains, and
                                       whether authorized hosts' home pages are fetched
  POST /discovery/run                  start a run in the background
  POST /discovery/hosts/{host}/status  ignore a host, or bring it back
  POST /discovery/authorize            authorize discovered hosts for scanning, in bulk
  GET  /discovery.csv                  the ranked list as CSV

Writes are operator work (the default for non-GET routes). Authorizing hosts from the
list takes the same attestation as creating a target, host by host, through the same
gates (scope rule, egress policy, ownership verification); discovery itself never scans.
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
    organisations: list[str] = Field(
        default_factory=list, max_length=20,
        description="Organisation names as certificates state them (e.g. Example Ltd), "
                    "searched for in public certificate logs while that switch is on.")
    check_authorized: bool = Field(
        default=True, description="Fetch the home page of each discovered host already "
                                  "authorized for scanning, once per run, to rank it. "
                                  "Hosts nobody authorized are never sent anything.")


class AuthorizeHostsIn(BaseModel):
    hosts: list[str] = Field(min_length=1, max_length=200,
                             description="Discovered hosts to authorize for scanning.")
    scheme: Literal["https", "http"] = Field(
        default="https", description="The scheme the scope rule for each host allows.")
    authorized_by: str = Field(default="", max_length=200)
    confirm: bool = False
    override_verification: bool = False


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
                                   organisations=payload.organisations,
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


#: How long bulk authorization waits for the newly authorized hosts' home pages before
#: answering; the fetches still running then carry on in the background.
_CHECK_WAIT_S = 60.0
#: Those background fetches, held so the event loop does not drop them unfinished.
_CHECKS_RUNNING: set[asyncio.Task] = set()


def _settled(task: asyncio.Task) -> None:
    _CHECKS_RUNNING.discard(task)
    if not task.cancelled():
        task.exception()  # retrieved: check_homes already keeps one host's error to itself


@router.post("/discovery/authorize")
async def authorize_hosts(payload: AuthorizeHostsIn, request: Request) -> dict[str, Any]:
    """Authorize discovered hosts for scanning, each as creating a target would: a scope
    rule for the host, the attestation recorded, egress policy and ownership verification
    applied. Only hosts on the discovery list are accepted. Each host's outcome is
    reported; one refused host does not stop the rest. A newly authorized host's home
    page is then fetched once, when that setting is on."""
    m = _m()
    caller = m._caller(request)
    if not payload.confirm or not payload.authorized_by.strip():
        raise HTTPException(status_code=400, detail="authorization attestation required")
    known = {h["host"] for h in m.state.repo.list_discovered()}
    results: list[dict[str, Any]] = []
    for host in dict.fromkeys(h.strip().lower().rstrip(".") for h in payload.hosts if h.strip()):
        if host not in known:
            results.append({"host": host, "authorized": False,
                            "reason": "not on the discovery list"})
            continue
        try:
            m._scope_and_authorize(f"{payload.scheme}://{host}/", payload.authorized_by,
                                   True, "discovery", caller, payload.override_verification)
        except HTTPException as exc:
            results.append({"host": host, "authorized": False, "reason": str(exc.detail)})
            continue
        results.append({"host": host, "authorized": True})
    authorized = [r["host"] for r in results if r["authorized"]]
    m.state.audit.record("discovery.authorized", actor=caller["id"], hosts=authorized,
                         refused=len(results) - len(authorized),
                         authorized_by=payload.authorized_by)
    checked = 0
    if authorized and discovery.settings(m.state)["check_authorized"]:
        task = asyncio.create_task(discovery.check_homes(
            m.state, authorized, m.state.fetch_discovered_home))
        _CHECKS_RUNNING.add(task)
        task.add_done_callback(_settled)
        try:
            # Shielded: a timeout ends the wait, not the fetches (each host's answer is
            # saved as it comes in).
            checked = await asyncio.wait_for(asyncio.shield(task), timeout=_CHECK_WAIT_S)
        except TimeoutError:
            checked = -1  # still fetching in the background
    return {"results": results, "authorized": len(authorized), "checked": checked}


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
