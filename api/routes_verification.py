"""Target ownership verification — proving the scanning party controls a host.

``POST /verifications`` issues a token and returns exactly what to publish (a DNS
TXT record or a file at a well-known URL). ``POST /verifications/{host}/check``
looks for it and, on success, marks the host verified. With
``DAST_REQUIRE_TARGET_VERIFICATION=1`` the scan-creating routes refuse unverified
hosts (see ``api.main._enforce_verification``).

Wire method names are the storage ones ("dns-txt" | "http-file"); the ownership
module speaks "dns" | "http".
"""

from __future__ import annotations

import importlib

from fastapi import APIRouter, HTTPException, Request, Response

from .schemas import VerificationCheckOut, VerificationIn, VerificationOut

router = APIRouter()

_TO_OWNERSHIP_METHOD = {"dns-txt": "dns", "http-file": "http"}
_WELL_KNOWN_PATH = "/.well-known/novascan-verify.txt"


def _m():  # type: ignore[no-untyped-def]
    from . import main

    return main


def _ownership():  # type: ignore[no-untyped-def]
    """The ownership module, imported lazily; 503 if this build lacks it."""
    try:
        return importlib.import_module("scanner.scope.ownership")
    except ImportError as exc:
        raise HTTPException(status_code=503, detail="ownership module unavailable") from exc


def _normalise(raw: str) -> str:
    try:
        normalise_host = importlib.import_module("scanner.scope.ownership").normalise_host
    except ImportError:  # module not present: minimal equivalent
        from scanner.scope import host_of

        host = (host_of(raw) if "://" in raw else raw.split("/", 1)[0]).strip().lower()
        return host.rstrip(".") if host and " " not in host else ""
    return normalise_host(raw) or ""


def _out(row: dict) -> VerificationOut:
    host, token, method = row["host"], row["token"], row["method"]
    dns_record = f'_novascan.{host} TXT "{token}"'
    http_url = f"https://{host}{_WELL_KNOWN_PATH}"
    if method == "http-file":
        instructions = (
            f"Serve a file at {http_url} whose content is the line {token} "
            f"(HTTP 200, no redirect), then POST /verifications/{host}/check."
        )
    else:
        instructions = (
            f"Add the DNS record {dns_record} (or the same TXT value on {host} itself), "
            f"wait for it to propagate, then POST /verifications/{host}/check."
        )
    return VerificationOut(
        host=host, method=method, verified=bool(row.get("verified")),
        verified_at=row.get("verified_at"), verified_by=row.get("verified_by"),
        created_at=row.get("created_at"), token=token, dns_record=dns_record,
        http_url=http_url, http_content=token, instructions=instructions,
    )


@router.post("/verifications", response_model=VerificationOut, status_code=201)
async def issue_verification(payload: VerificationIn, request: Request) -> VerificationOut:
    """Issue (or re-issue, which resets any earlier proof) a token for a host."""
    m = _m()
    host = _normalise(payload.host)
    if not host:
        raise HTTPException(status_code=422, detail=f"invalid host {payload.host!r}")
    token = _ownership().issue_token(host)
    row = m.state.repo.issue_verification(host, token, payload.method)
    m.state.audit.record(
        "verification.issued", target=host, method=payload.method,
        actor=m._caller(request)["id"],
    )
    return _out(row)


@router.get("/verifications", response_model=list[VerificationOut])
async def list_verifications() -> list[VerificationOut]:
    return [_out(r) for r in _m().state.repo.list_verifications()]


@router.get("/verifications/{host}", response_model=VerificationOut)
async def get_verification(host: str) -> VerificationOut:
    row = _m().state.repo.get_verification(_normalise(host))
    if row is None:
        raise HTTPException(status_code=404, detail="no verification for that host")
    return _out(row)


@router.post("/verifications/{host}/check", response_model=VerificationCheckOut)
async def check_verification(host: str, request: Request) -> VerificationCheckOut:
    m = _m()
    host = _normalise(host)
    row = m.state.repo.get_verification(host)
    if row is None:
        raise HTTPException(
            status_code=404, detail="no verification issued for that host — POST /verifications"
        )
    method = _TO_OWNERSHIP_METHOD.get(row["method"])
    if method is None:
        raise HTTPException(
            status_code=422, detail=f"verification method {row['method']!r} cannot be checked"
        )
    ownership = _ownership()
    caller = m._caller(request)
    result = await ownership.verify(host, row["token"], method)
    if result.ok:
        m.state.repo.mark_verified(host, by=caller["id"])
    m.state.audit.record(
        "verification.checked", target=host, method=row["method"], ok=result.ok,
        detail=result.detail, actor=caller["id"],
    )
    return VerificationCheckOut(
        host=host, method=row["method"], ok=result.ok, detail=result.detail,
        verified=m.state.repo.is_verified(host),
    )


@router.delete("/verifications/{host}", status_code=204)
async def delete_verification(host: str, request: Request) -> Response:
    m = _m()
    host = _normalise(host)
    if not m.state.repo.delete_verification(host):
        raise HTTPException(status_code=404, detail="no verification for that host")
    m.state.audit.record("verification.deleted", target=host, actor=m._caller(request)["id"])
    return Response(status_code=204)
