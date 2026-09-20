"""SIEM export — normalized security events, CEF/LEEF/ECS formatters, and delivery sinks.

Pipeline::

    events = siem_events(scan, findings, event="scan.completed")   # list[dict]
    sink = sink_from_config(config)                                 # SiemSink
    result = await sink.send(events)                                # SinkResult(sent, errors)

Event model
-----------
:func:`siem_events` emits one ``event_type="finding"`` event per finding plus one
``event_type="scan"`` summary event (last). Every event has the same keys
(:data:`EVENT_FIELDS`; ``None`` where not applicable), and the scan event also carries
``counts``. No proving transaction, no request/response bodies and no raw evidence
leave NovaScan: only ``evidence_summary``, a short, secret-masked sentence.

Formatters: :func:`to_cef` (ArcSight CEF:0), :func:`to_leef` (QRadar LEEF:2.0, tab
delimited), :func:`to_ecs` (Elastic Common Schema document), :func:`to_ndjson`.

Sinks
-----
Every sink has ``kind`` and ``async send(events) -> SinkResult`` and never raises on
delivery failure. HTTP sinks retry on 5xx and network errors (``max_attempts`` = 3,
exponential ``backoff``, injectable ``sleep``); 4xx is final. Secrets never appear in
``errors`` or ``repr``. Config dicts for :func:`sink_from_config` (``kind`` selects;
missing or invalid values raise ``ValueError``)::

    {"kind": "splunk_hec", "url": "https://splunk:8088", "token": "<HEC token>",
     "index"?: str, "source"?: "novascan", "sourcetype"?: "novascan:finding",
     "verify_tls"?: true}
    {"kind": "syslog", "host": "siem.local", "port"?: 514 | 6514 (tls),
     "protocol"?: "udp" | "tcp" | "tls", "format"?: "cef" | "leef",
     "facility"?: "local0" | 0..23, "ca_bundle"?: "/path/ca.pem"}
    {"kind": "http_ndjson", "url": "https://collector/ingest",
     "headers"?: {str: str}, "secret"?: str}
    {"kind": "elastic", "url": "https://es:9200", "index": "novascan-findings",
     "api_key"?: str, "username"?: str, "password"?: str, "verify_tls"?: true}
    {"kind": "sentinel", "workspace_id": "<uuid>", "shared_key": "<base64 key>",
     "log_type"?: "NovaScan"}

Bulk export: :func:`export_ndjson` streams NDJSON chunks (one per scan) for a
scheduled dump.

Call surface::

    siem_events(scan: Mapping, findings: list[Finding | dict], *, event: str,
                now: datetime | None = None) -> list[dict]
    to_cef(event: Mapping) -> str
    to_leef(event: Mapping) -> str
    to_ecs(event: Mapping) -> dict
    to_ndjson(events: Iterable[Mapping]) -> bytes
    SinkResult(sent: int = 0, errors: list[str] = [])
    SplunkHecSink(url, token, index=None, source="novascan",
                  sourcetype="novascan:finding", verify_tls=True, **common)
    SyslogSink(host, port=None, protocol="udp", format="cef", facility="local0",
               ca_bundle=None, *, app_name="novascan", hostname=None, timeout=10.0,
               max_attempts=3, backoff=0.5, sleep=None)
    HttpNdjsonSink(url, headers=None, secret=None, **common)
    ElasticBulkSink(url, index, api_key=None, username=None, password=None,
                    verify_tls=True, **common)
    SentinelSink(workspace_id, shared_key, log_type="NovaScan", *,
                 clock=None, **common)
    # common: timeout=10.0, max_attempts=3, backoff=0.5, sleep=None, batch_size=500
    sink_from_config(config: Mapping, *, sleep=None) -> SiemSink
    export_ndjson(scans: list[dict], findings_by_scan: dict[str, list], *,
                  since: datetime | None) -> Iterator[bytes]
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import math
import re
import socket
import ssl
from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import format_datetime
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlsplit

import httpx

from detection import Finding

from .notifications import SIGNATURE_HEADER, finding_to_dict, sign_payload

VENDOR = "NovaScan"
PRODUCT = "DAST"
PRODUCT_VERSION = "0.1.0"

KINDS = ("splunk_hec", "syslog", "http_ndjson", "elastic", "sentinel")

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
#: Band → 0-10 score, used only when a finding carries no CVSS score.
SEVERITY_BAND_SCORE = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 3.0, "info": 0.0}
#: Band → RFC 5424 severity (2 crit, 3 err, 4 warning, 5 notice, 6 info).
_SYSLOG_SEVERITY = {"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6}
_FACILITIES = {
    "kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6,
    "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11,
    **{f"local{i}": 16 + i for i in range(8)},
}

EVENT_FIELDS = (
    "timestamp", "event_type", "event", "scan_id", "target", "workspace_id",
    "severity", "severity_score", "title", "check_id", "cwe", "owasp", "url", "param",
    "location", "method", "fingerprint", "status", "verified", "confidence",
    "cvss_score", "cvss_vector", "evidence_summary",
)

_MAX_SUMMARY = 200
_MAX_ERROR = 300
_SUMMARY_KEYS = ("summary", "detail", "description", "reason", "verification", "matched")


# ================================================================== event model
def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _parse_dt(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _iso_utc(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _severity_score(severity: str, cvss: Any) -> float:
    try:
        score = float(cvss or 0.0)
    except (TypeError, ValueError):
        score = 0.0
    if score > 0 and not math.isnan(score):
        return round(min(score, 10.0), 1)
    return SEVERITY_BAND_SCORE.get(severity, 0.0)


def _evidence_summary(evidence: Any) -> str | None:
    """A short, secret-masked sentence about the evidence — never the evidence itself."""
    if not isinstance(evidence, Mapping) or not evidence:
        return None
    from detection.evidence import redact_text

    text = None
    for key in _SUMMARY_KEYS:
        value = evidence.get(key)
        if isinstance(value, str) and value.strip():
            text = value
            break
    if text is None:
        keys = [str(k) for k in list(evidence)[:8]]
        text = "evidence fields: " + ", ".join(keys)
    text = redact_text(" ".join(text.split()))
    return text if len(text) <= _MAX_SUMMARY else text[: _MAX_SUMMARY - 1] + "…"


def _blank_event() -> dict[str, Any]:
    return {k: None for k in EVENT_FIELDS}


def siem_events(
    scan: Mapping,
    findings: list[Finding] | list[dict],
    *,
    event: str,
    now: datetime | None = None,
) -> list[dict]:
    """Normalize a scan and its findings into SIEM events (findings first, scan last).

    ``scan`` keys used: ``id``, ``target`` (else ``seed_url``), ``status``,
    ``workspace_id``, ``finished_at`` / ``started_at`` (datetime or ISO string).
    ``timestamp`` is ``finished_at``, else ``started_at``, else ``now`` (default: the
    current time), as ISO-8601 UTC with a ``Z`` suffix. ``event`` is the platform event
    name (e.g. ``"scan.completed"``) and is copied verbatim onto every event.
    """
    when = (
        _parse_dt(scan.get("finished_at"))
        or _parse_dt(scan.get("started_at"))
        or _parse_dt(now)
        or datetime.now(UTC)
    )
    base = {
        "timestamp": _iso_utc(when),
        "event": str(event),
        "scan_id": None if scan.get("id") is None else str(scan.get("id")),
        "target": scan.get("target") or scan.get("seed_url"),
        "workspace_id": None if scan.get("workspace_id") is None else str(scan["workspace_id"]),
    }
    out: list[dict] = []
    counts = {s: 0 for s in _SEVERITY_ORDER}
    top_sev, top_score = "info", 0.0
    for finding in findings or []:
        d = finding_to_dict(finding)
        sev = str(d.get("severity") or "info").lower()
        if sev not in _SEVERITY_RANK:
            sev = "info"
        counts[sev] += 1
        score = _severity_score(sev, d.get("cvss_score"))
        if _SEVERITY_RANK[sev] > _SEVERITY_RANK[top_sev]:
            top_sev = sev
        top_score = max(top_score, score)
        confidence = d.get("confidence")
        cvss = d.get("cvss_score")
        ev = _blank_event()
        ev.update(base)
        ev.update(
            {
                "event_type": "finding",
                "severity": sev,
                "severity_score": score,
                "title": d.get("title"),
                "check_id": d.get("check_id"),
                "cwe": d.get("cwe") or None,
                "owasp": d.get("owasp") or None,
                "url": d.get("target_url"),
                "param": d.get("param"),
                "location": d.get("location"),
                "method": d.get("method"),
                "fingerprint": d.get("fingerprint"),
                "status": d.get("status") or "new",
                "verified": bool(_get(finding, "verified", False)),
                "confidence": float(confidence) if confidence is not None else None,
                "cvss_score": float(cvss) if cvss else None,
                "cvss_vector": d.get("cvss_vector") or None,
                "evidence_summary": _evidence_summary(d.get("evidence")),
            }
        )
        out.append(ev)
    total = sum(counts.values())
    summary = _blank_event()
    summary.update(base)
    summary.update(
        {
            "event_type": "scan",
            "severity": top_sev,
            "severity_score": top_score if total else 0.0,
            "title": f"Scan of {base['target'] or 'target'} {scan.get('status') or 'completed'}"
            f" with {total} finding(s)",
            "check_id": "scan",
            "url": scan.get("seed_url") or None,
            "status": scan.get("status"),
            "counts": {**counts, "total": total},
        }
    )
    out.append(summary)
    return out


# ================================================================== formatters
def _one_line(value: Any) -> str:
    return re.sub(r"[\r\n]+", " ", "" if value is None else str(value))


def _cef_header(value: Any) -> str:
    return _one_line(value).replace("\\", "\\\\").replace("|", "\\|")


def _cef_ext(value: Any) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\\", "\\\\").replace("=", "\\=")
    return text.replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\r")


def _int_severity(event: Mapping) -> int:
    try:
        score = float(event.get("severity_score") or 0.0)
    except (TypeError, ValueError):
        score = 0.0
    return max(0, min(10, int(math.floor(score + 0.5))))


def _epoch_ms(event: Mapping) -> int | None:
    dt = _parse_dt(event.get("timestamp"))
    return int(dt.timestamp() * 1000) if dt else None


def _host(url: Any) -> str | None:
    try:
        return urlsplit(str(url)).hostname if url else None
    except ValueError:
        return None


def to_cef(event: Mapping) -> str:
    """ArcSight CEF:0 line: ``CEF:0|NovaScan|DAST|ver|check_id|title|sev|extensions``.

    Header fields escape ``\\`` and ``|``; extension values escape ``\\``, ``=`` and
    line breaks (``\\n`` / ``\\r``). Severity is ``severity_score`` rounded to 0-10.
    """
    header = "|".join(
        [
            "CEF:0",
            _cef_header(VENDOR),
            _cef_header(PRODUCT),
            _cef_header(PRODUCT_VERSION),
            _cef_header(event.get("check_id") or event.get("event_type") or "event"),
            _cef_header(event.get("title") or event.get("event") or "NovaScan event"),
            str(_int_severity(event)),
        ]
    )
    pairs: list[tuple[str, Any]] = [
        ("rt", _epoch_ms(event)),
        ("cat", event.get("event")),
        ("act", event.get("status")),
        ("request", event.get("url")),
        ("requestMethod", event.get("method")),
        ("dhost", _host(event.get("url")) or event.get("target")),
        ("externalId", event.get("fingerprint")),
        ("msg", event.get("evidence_summary")),
        ("cs1Label", "cwe"), ("cs1", event.get("cwe")),
        ("cs2Label", "owasp"), ("cs2", event.get("owasp")),
        ("cs3Label", "scanId"), ("cs3", event.get("scan_id")),
        ("cs4Label", "workspaceId"), ("cs4", event.get("workspace_id")),
        ("cs5Label", "param"), ("cs5", event.get("param")),
        ("cs6Label", "severity"), ("cs6", event.get("severity")),
        ("cfp1Label", "cvssScore"), ("cfp1", event.get("cvss_score")),
        ("cn1Label", "verified"),
        ("cn1", None if event.get("verified") is None else int(bool(event.get("verified")))),
    ]
    present = []
    for i, (key, value) in enumerate(pairs):
        if key.endswith("Label"):
            continue
        if value is None or value == "":
            continue
        if i > 0 and pairs[i - 1][0] == f"{key}Label":
            present.append(f"{pairs[i - 1][0]}={_cef_ext(pairs[i - 1][1])}")
        present.append(f"{key}={_cef_ext(value)}")
    return header + "|" + " ".join(present)


def _leef_header(value: Any) -> str:
    return _one_line(value).replace("\\", "\\\\").replace("|", "\\|").replace("\t", " ")


def _leef_value(value: Any) -> str:
    return re.sub(r"[\t\r\n]+", " ", "" if value is None else str(value))


def to_leef(event: Mapping) -> str:
    """QRadar LEEF:2.0 line, tab-delimited attributes (delimiter field ``x09``).

    Header fields escape ``\\`` and ``|``; attribute values have tabs and line breaks
    collapsed to spaces. ``sev`` is the 0-10 score clamped to LEEF's 1-10 range.
    """
    header = "|".join(
        [
            "LEEF:2.0",
            _leef_header(VENDOR),
            _leef_header(PRODUCT),
            _leef_header(PRODUCT_VERSION),
            _leef_header(event.get("check_id") or event.get("event_type") or "event"),
            "x09",
        ]
    )
    attrs: list[tuple[str, Any]] = [
        ("devTime", event.get("timestamp")),
        ("devTimeFormat", "yyyy-MM-dd'T'HH:mm:ss.SSSX"),
        ("sev", max(1, _int_severity(event))),
        ("cat", event.get("event")),
        ("name", event.get("title")),
        ("url", event.get("url")),
        ("dst", _host(event.get("url")) or event.get("target")),
        ("method", event.get("method")),
        ("param", event.get("param")),
        ("severity", event.get("severity")),
        ("cvssScore", event.get("cvss_score")),
        ("cwe", event.get("cwe")),
        ("owasp", event.get("owasp")),
        ("fingerprint", event.get("fingerprint")),
        ("status", event.get("status")),
        ("verified", event.get("verified")),
        ("scanId", event.get("scan_id")),
        ("workspaceId", event.get("workspace_id")),
        ("summary", event.get("evidence_summary")),
    ]
    body = "\t".join(
        f"{k}={_leef_value(str(v).lower() if isinstance(v, bool) else v)}"
        for k, v in attrs
        if v is not None and v != ""
    )
    return header + "|" + body


def _prune(value: Any) -> Any:
    if isinstance(value, dict):
        pruned = {k: _prune(v) for k, v in value.items()}
        return {k: v for k, v in pruned.items() if v not in (None, "", [], {})}
    return value


def to_ecs(event: Mapping) -> dict:
    """Elastic Common Schema document for one event (empty fields omitted)."""
    from .trackers import cwe_url

    is_finding = event.get("event_type") == "finding"
    sev = str(event.get("severity") or "info")
    cwe = event.get("cwe")
    labels = {
        k: str(event[k]).lower() if isinstance(event.get(k), bool) else str(event[k])
        for k in ("scan_id", "workspace_id", "fingerprint", "status", "verified", "param",
                  "target", "event_type")
        if event.get(k) is not None and event.get(k) != ""
    }
    doc: dict[str, Any] = {
        "@timestamp": event.get("timestamp"),
        "message": event.get("title"),
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "alert" if is_finding else "event",
            "category": ["vulnerability"] if is_finding else ["configuration"],
            "type": ["info"],
            "action": event.get("event"),
            "severity": _int_severity(event),
            "module": "novascan",
            "dataset": f"novascan.{event.get('event_type') or 'event'}",
            "id": event.get("fingerprint"),
        },
        "observer": {"vendor": VENDOR, "product": PRODUCT, "version": PRODUCT_VERSION,
                     "type": "dast"},
        "rule": {"id": event.get("check_id"), "name": event.get("title")},
        "url": {"full": event.get("url"), "domain": _host(event.get("url"))},
        "labels": labels,
    }
    if is_finding:
        doc["vulnerability"] = {
            "id": cwe or event.get("check_id"),
            "category": [c for c in (event.get("owasp"), cwe) if c],
            "classification": "CWE" if cwe else None,
            "severity": sev.capitalize(),
            "score": {"base": event.get("cvss_score"),
                      "version": "3.1" if event.get("cvss_score") else None},
            "reference": cwe_url(str(cwe)) if cwe else None,
            "description": event.get("evidence_summary"),
            "scanner": {"vendor": VENDOR},
        }
    if event.get("counts") is not None:
        doc["novascan"] = {"counts": dict(event["counts"])}
    return _prune(doc)


def _dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False, default=str)


def to_ndjson(events: Iterable[Mapping]) -> bytes:
    """One compact JSON object per line (sorted keys), newline-terminated, UTF-8."""
    return "".join(_dumps(dict(e)) + "\n" for e in events).encode("utf-8")


# ================================================================== sinks: common
Sleeper = Callable[[float], Awaitable[None]]


@dataclass
class SinkResult:
    """``sent`` events acknowledged by the sink; ``errors`` are redacted messages."""

    sent: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


@runtime_checkable
class SiemSink(Protocol):
    kind: str

    async def send(self, events: list[dict]) -> SinkResult: ...


def _redact(text: str, secrets: Iterable[str | None]) -> str:
    for s in secrets:
        if s and len(s) >= 3:
            text = text.replace(s, "[redacted]")
    if len(text) > _MAX_ERROR:
        text = text[:_MAX_ERROR] + "…"
    return text


def _http_url(url: Any, name: str = "url") -> str:
    text = str(url or "").strip()
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"{name} must be an absolute http(s) URL")
    if parts.username or parts.password:
        raise ValueError(f"{name} must not embed credentials")
    return text.rstrip("/")


def _batches(items: list, size: int) -> Iterator[list]:
    for i in range(0, len(items), size):
        yield items[i : i + size]


class _Retrying:
    kind = ""

    def __init__(
        self,
        *,
        timeout: float = 10.0,
        max_attempts: int = 3,
        backoff: float = 0.5,
        sleep: Sleeper | None = None,
        batch_size: int = 500,
    ) -> None:
        self._timeout = float(timeout)
        self._max_attempts = max(1, int(max_attempts))
        self._backoff = float(backoff)
        self._sleep = sleep
        self._batch_size = max(1, int(batch_size))

    def _secrets(self) -> tuple[str | None, ...]:
        return ()

    def _err(self, message: str) -> str:
        return f"{self.kind}: {_redact(message, self._secrets())}"

    async def _pause(self, attempt: int) -> None:
        if attempt + 1 < self._max_attempts:
            await (self._sleep or asyncio.sleep)(self._backoff * (2**attempt))


class _HttpSink(_Retrying):
    verify_tls = True

    async def _post(
        self,
        client: httpx.AsyncClient,
        url: str,
        content: bytes,
        headers: Callable[[], dict[str, str]] | dict[str, str],
        check: Callable[[httpx.Response], str | None] | None = None,
    ) -> tuple[httpx.Response | None, str | None]:
        """POST with retry. Returns ``(response, None)`` on success, else ``(resp?, err)``."""
        last = "no attempts"
        for attempt in range(self._max_attempts):
            try:
                hdrs = headers() if callable(headers) else headers
                resp = await client.post(url, content=content, headers=hdrs)
            except Exception as exc:  # noqa: BLE001 — delivery is best-effort
                last = f"{type(exc).__name__}: {exc}"
            else:
                if resp.status_code < 400:
                    problem = check(resp) if check else None
                    if problem is None:
                        return resp, None
                    return resp, self._err(problem)
                last = f"HTTP {resp.status_code}"
                if resp.status_code < 500:
                    return resp, self._err(last)
            await self._pause(attempt)
        return None, self._err(f"{last} after {self._max_attempts} attempt(s)")

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=self._timeout, verify=self.verify_tls)

    async def send(self, events: list[dict]) -> SinkResult:
        result = SinkResult()
        events = list(events or [])
        if not events:
            return result
        try:
            async with self._client() as client:
                for batch in _batches(events, self._batch_size):
                    sent, err = await self._send_batch(client, batch)
                    result.sent += sent
                    if err:
                        result.errors.append(err)
        except Exception as exc:  # noqa: BLE001 — never raise out of send()
            result.errors.append(self._err(f"{type(exc).__name__}: {exc}"))
        return result

    async def _send_batch(
        self, client: httpx.AsyncClient, batch: list[dict]
    ) -> tuple[int, str | None]:  # pragma: no cover - abstract
        raise NotImplementedError


# ================================================================== Splunk HEC
class SplunkHecSink(_HttpSink):
    """Splunk HTTP Event Collector (``/services/collector/event``, batched JSON)."""

    kind = "splunk_hec"
    PATH = "/services/collector/event"

    def __init__(
        self,
        url: str,
        token: str,
        index: str | None = None,
        source: str = "novascan",
        sourcetype: str = "novascan:finding",
        verify_tls: bool = True,
        **common: Any,
    ) -> None:
        super().__init__(**common)
        base = _http_url(url)
        if not base.endswith(self.PATH):
            base = base.split("/services/collector")[0] + self.PATH
        self.url = base
        if not token or not isinstance(token, str):
            raise ValueError("splunk_hec needs a token")
        self._token = token
        self.index = index or None
        self.source = source or "novascan"
        self.sourcetype = sourcetype or "novascan:finding"
        self.verify_tls = bool(verify_tls)

    def __repr__(self) -> str:
        return f"SplunkHecSink(url={self.url!r}, index={self.index!r}, token='[redacted]')"

    def _secrets(self) -> tuple[str | None, ...]:
        return (self._token,)

    def payload(self, events: list[dict]) -> bytes:
        lines = []
        for ev in events:
            dt = _parse_dt(ev.get("timestamp"))
            item: dict[str, Any] = {
                "event": ev, "source": self.source, "sourcetype": self.sourcetype,
            }
            if dt is not None:
                item["time"] = round(dt.timestamp(), 3)
            if self.index:
                item["index"] = self.index
            lines.append(_dumps(item))
        return "\n".join(lines).encode("utf-8")

    async def _send_batch(self, client, batch):
        headers = {
            "Authorization": f"Splunk {self._token}",
            "Content-Type": "application/json",
            "User-Agent": "NovaScan-SIEM",
        }

        def check(resp: httpx.Response) -> str | None:
            try:
                body = resp.json()
            except ValueError:
                return None
            if isinstance(body, dict) and body.get("code") not in (None, 0):
                return f"HEC code {body.get('code')}: {body.get('text')}"
            return None

        _, err = await self._post(client, self.url, self.payload(batch), headers, check)
        return (0, err) if err else (len(batch), None)


# ================================================================== HTTP NDJSON
class HttpNdjsonSink(_HttpSink):
    """POST NDJSON to any collector; ``X-NovaScan-Signature: sha256=<hmac>`` if secret."""

    kind = "http_ndjson"

    def __init__(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        secret: str | None = None,
        **common: Any,
    ) -> None:
        super().__init__(**common)
        self.url = _http_url(url)
        self._headers: dict[str, str] = {}
        for k, v in (headers or {}).items():
            k, v = str(k), str(v)
            if any(c in k + v for c in "\r\n") or not k.strip():
                raise ValueError("http_ndjson headers must not contain line breaks")
            self._headers[k] = v
        self._secret = secret or None

    def __repr__(self) -> str:
        return (
            f"HttpNdjsonSink(url={self.url!r}, headers={sorted(self._headers)!r}, "
            f"secret={'[redacted]' if self._secret else None})"
        )

    def _secrets(self) -> tuple[str | None, ...]:
        return (self._secret, *self._headers.values())

    async def _send_batch(self, client, batch):
        body = to_ndjson(batch)
        headers = {
            "Content-Type": "application/x-ndjson",
            "User-Agent": "NovaScan-SIEM",
            **self._headers,
        }
        if self._secret:
            headers[SIGNATURE_HEADER] = sign_payload(self._secret, body)
        _, err = await self._post(client, self.url, body, headers)
        return (0, err) if err else (len(batch), None)


# ================================================================== Elasticsearch
_ES_INDEX = re.compile(r"^[a-z0-9][a-z0-9._+-]{0,254}$")


class ElasticBulkSink(_HttpSink):
    """Elasticsearch / OpenSearch ``_bulk`` API with ECS documents (``create`` ops,
    so it works for data streams as well as plain indices)."""

    kind = "elastic"

    def __init__(
        self,
        url: str,
        index: str,
        api_key: str | None = None,
        username: str | None = None,
        password: str | None = None,
        verify_tls: bool = True,
        **common: Any,
    ) -> None:
        super().__init__(**common)
        self.url = _http_url(url)
        if not isinstance(index, str) or not _ES_INDEX.match(index) or index in (".", ".."):
            raise ValueError("elastic index must be a valid lowercase index name")
        self.index = index
        if api_key and (username or password):
            raise ValueError("elastic: use api_key or username/password, not both")
        if bool(username) != bool(password):
            raise ValueError("elastic: username and password go together")
        self._api_key = api_key or None
        self._username = username or None
        self._password = password or None
        self.verify_tls = bool(verify_tls)

    def __repr__(self) -> str:
        auth = "api_key" if self._api_key else ("basic" if self._username else None)
        return f"ElasticBulkSink(url={self.url!r}, index={self.index!r}, auth={auth!r})"

    def _secrets(self) -> tuple[str | None, ...]:
        basic = None
        if self._username:
            basic = base64.b64encode(f"{self._username}:{self._password}".encode()).decode()
        return (self._api_key, self._password, basic)

    def _auth_headers(self) -> dict[str, str]:
        if self._api_key:
            return {"Authorization": f"ApiKey {self._api_key}"}
        if self._username:
            token = base64.b64encode(f"{self._username}:{self._password}".encode()).decode()
            return {"Authorization": f"Basic {token}"}
        return {}

    def payload(self, events: list[dict]) -> bytes:
        action = _dumps({"create": {"_index": self.index}})
        return "".join(f"{action}\n{_dumps(to_ecs(ev))}\n" for ev in events).encode("utf-8")

    async def _send_batch(self, client, batch):
        headers = {
            "Content-Type": "application/x-ndjson",
            "User-Agent": "NovaScan-SIEM",
            **self._auth_headers(),
        }
        resp, err = await self._post(client, f"{self.url}/_bulk", self.payload(batch), headers)
        if err or resp is None:
            return 0, err
        try:
            body = resp.json()
        except ValueError:
            return len(batch), None
        if not isinstance(body, dict) or not body.get("errors"):
            return len(batch), None
        failed = 0
        reasons: list[str] = []
        for item in body.get("items") or []:
            op = next(iter(item.values()), {}) if isinstance(item, dict) else {}
            if isinstance(op, dict) and (op.get("error") or int(op.get("status") or 0) >= 300):
                failed += 1
                e = op.get("error")
                reason = e.get("type") if isinstance(e, dict) else str(e or op.get("status"))
                if reason not in reasons:
                    reasons.append(str(reason))
        failed = min(failed or len(batch), len(batch))
        return len(batch) - failed, self._err(
            f"{failed} of {len(batch)} document(s) rejected ({', '.join(reasons[:3])})"
        )


# ================================================================== Azure Sentinel
_WORKSPACE_ID = re.compile(r"^[0-9a-fA-F-]{8,64}$")
_LOG_TYPE = re.compile(r"^[A-Za-z0-9_]{1,100}$")


def sentinel_signature(
    workspace_id: str, shared_key: str, date: str, content_length: int,
    method: str = "POST", content_type: str = "application/json", resource: str = "/api/logs",
) -> str:
    """``SharedKey <workspace>:<base64 hmac-sha256>`` per the HTTP Data Collector API."""
    import hashlib
    import hmac

    string_to_hash = (
        f"{method}\n{content_length}\n{content_type}\nx-ms-date:{date}\n{resource}"
    )
    key = base64.b64decode(shared_key)
    digest = hmac.new(key, string_to_hash.encode("utf-8"), hashlib.sha256).digest()
    return f"SharedKey {workspace_id}:{base64.b64encode(digest).decode()}"


class SentinelSink(_HttpSink):
    """Microsoft Sentinel / Azure Monitor HTTP Data Collector API (custom log
    ``<log_type>_CL``). Note Microsoft is retiring this API in favour of the Logs
    Ingestion API; this sink targets the documented legacy endpoint."""

    kind = "sentinel"
    API_VERSION = "2016-04-01"

    def __init__(
        self,
        workspace_id: str,
        shared_key: str,
        log_type: str = "NovaScan",
        *,
        clock: Callable[[], datetime] | None = None,
        endpoint: str | None = None,
        **common: Any,
    ) -> None:
        super().__init__(**common)
        if not isinstance(workspace_id, str) or not _WORKSPACE_ID.match(workspace_id):
            raise ValueError("sentinel workspace_id must be the workspace GUID")
        if not isinstance(log_type, str) or not _LOG_TYPE.match(log_type):
            raise ValueError("sentinel log_type must be letters, digits or _ (max 100)")
        try:
            if not shared_key or not base64.b64decode(shared_key, validate=True):
                raise ValueError
        except (ValueError, TypeError, binascii.Error):
            raise ValueError("sentinel shared_key must be the base64 workspace key") from None
        self.workspace_id = workspace_id
        self._shared_key = shared_key
        self.log_type = log_type
        self._clock = clock or (lambda: datetime.now(UTC))
        base = endpoint or f"https://{workspace_id}.ods.opinsights.azure.com"
        self.url = f"{_http_url(base, 'endpoint')}/api/logs?api-version={self.API_VERSION}"

    def __repr__(self) -> str:
        return (
            f"SentinelSink(workspace_id={self.workspace_id!r}, log_type={self.log_type!r}, "
            "shared_key='[redacted]')"
        )

    def _secrets(self) -> tuple[str | None, ...]:
        return (self._shared_key,)

    def headers_for(self, body: bytes) -> dict[str, str]:
        date = format_datetime(self._clock().astimezone(UTC), usegmt=True)
        return {
            "Content-Type": "application/json",
            "Authorization": sentinel_signature(
                self.workspace_id, self._shared_key, date, len(body)
            ),
            "Log-Type": self.log_type,
            "x-ms-date": date,
            "time-generated-field": "timestamp",
            "User-Agent": "NovaScan-SIEM",
        }

    async def _send_batch(self, client, batch):
        rows = []
        for ev in batch:
            row = dict(ev)
            if isinstance(row.get("counts"), Mapping):
                row["counts"] = _dumps(row["counts"])
            rows.append(row)
        body = _dumps(rows).encode("utf-8")
        # Headers are rebuilt per attempt so x-ms-date stays fresh across retries.
        _, err = await self._post(client, self.url, body, lambda: self.headers_for(body))
        return (0, err) if err else (len(batch), None)


# ================================================================== syslog
_HOSTNAME_BAD = re.compile(r"[^\x21-\x7e]")


class SyslogSink(_Retrying):
    """RFC 5424 syslog carrying CEF or LEEF. UDP: one datagram per event. TCP/TLS:
    octet-counting framing (``<len> <msg>``, RFC 6587 / RFC 5425)."""

    kind = "syslog"

    def __init__(
        self,
        host: str,
        port: int | None = None,
        protocol: str = "udp",
        format: str = "cef",
        facility: str | int = "local0",
        ca_bundle: str | None = None,
        *,
        app_name: str = "novascan",
        hostname: str | None = None,
        timeout: float = 10.0,
        max_attempts: int = 3,
        backoff: float = 0.5,
        sleep: Sleeper | None = None,
    ) -> None:
        super().__init__(timeout=timeout, max_attempts=max_attempts, backoff=backoff, sleep=sleep)
        if not host or not isinstance(host, str) or _HOSTNAME_BAD.search(host):
            raise ValueError("syslog needs a host")
        self.host = host
        self.protocol = str(protocol or "udp").lower()
        if self.protocol not in ("udp", "tcp", "tls"):
            raise ValueError("syslog protocol must be udp, tcp or tls")
        self.format = str(format or "cef").lower()
        if self.format not in ("cef", "leef"):
            raise ValueError("syslog format must be cef or leef")
        if port is None:
            port = 6514 if self.protocol == "tls" else 514
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("syslog port must be 1..65535")
        self.port = port
        if isinstance(facility, str):
            if facility.lower() not in _FACILITIES:
                raise ValueError(f"unknown syslog facility {facility!r}")
            facility = _FACILITIES[facility.lower()]
        if isinstance(facility, bool) or not isinstance(facility, int) or not 0 <= facility <= 23:
            raise ValueError("syslog facility must be 0..23 or a facility name")
        self.facility = facility
        if ca_bundle is not None and self.protocol != "tls":
            raise ValueError("ca_bundle only applies to protocol 'tls'")
        self.ca_bundle = ca_bundle
        self.app_name = (_HOSTNAME_BAD.sub("", app_name) or "novascan")[:48]
        name = hostname or socket.gethostname() or "-"
        self.hostname = (_HOSTNAME_BAD.sub("", name) or "-")[:255]

    def __repr__(self) -> str:
        return (
            f"SyslogSink(host={self.host!r}, port={self.port}, protocol={self.protocol!r}, "
            f"format={self.format!r}, facility={self.facility})"
        )

    def format_message(self, event: Mapping) -> bytes:
        """One RFC 5424 message (no transport framing)."""
        sev = _SYSLOG_SEVERITY.get(str(event.get("severity") or "info"), 6)
        if event.get("event_type") == "scan" and not (event.get("counts") or {}).get("total"):
            sev = 6
        pri = self.facility * 8 + sev
        dt = _parse_dt(event.get("timestamp")) or datetime.now(UTC)
        msgid = "finding" if event.get("event_type") == "finding" else "scan"
        payload = to_cef(event) if self.format == "cef" else to_leef(event)
        return (
            f"<{pri}>1 {_iso_utc(dt)} {self.hostname} {self.app_name} - {msgid} - {payload}"
        ).encode()

    def _ssl_context(self) -> ssl.SSLContext:
        return ssl.create_default_context(cafile=self.ca_bundle)

    async def send(self, events: list[dict]) -> SinkResult:
        result = SinkResult()
        try:
            messages = [self.format_message(ev) for ev in events or []]
        except Exception as exc:  # noqa: BLE001
            result.errors.append(self._err(f"render failed: {type(exc).__name__}: {exc}"))
            return result
        if not messages:
            return result
        if self.protocol == "udp":
            await self._send_udp(messages, result)
        else:
            await self._send_stream(messages, result)
        return result

    async def _send_udp(self, messages: list[bytes], result: SinkResult) -> None:
        last = "no attempts"
        for attempt in range(self._max_attempts):
            transport = None
            try:
                loop = asyncio.get_running_loop()
                transport, _ = await asyncio.wait_for(
                    loop.create_datagram_endpoint(
                        asyncio.DatagramProtocol, remote_addr=(self.host, self.port)
                    ),
                    self._timeout,
                )
                while result.sent < len(messages):
                    transport.sendto(messages[result.sent])
                    result.sent += 1
                return
            except Exception as exc:  # noqa: BLE001
                last = f"{type(exc).__name__}: {exc}"
            finally:
                if transport is not None:
                    transport.close()
            await self._pause(attempt)
        result.errors.append(self._err(f"{last} after {self._max_attempts} attempt(s)"))

    async def _send_stream(self, messages: list[bytes], result: SinkResult) -> None:
        last = "no attempts"
        for attempt in range(self._max_attempts):
            writer = None
            try:
                kwargs: dict[str, Any] = {}
                if self.protocol == "tls":
                    kwargs = {"ssl": self._ssl_context(), "server_hostname": self.host}
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(self.host, self.port, **kwargs), self._timeout
                )
                while result.sent < len(messages):
                    msg = messages[result.sent]
                    writer.write(str(len(msg)).encode() + b" " + msg)
                    await asyncio.wait_for(writer.drain(), self._timeout)
                    result.sent += 1
                return
            except Exception as exc:  # noqa: BLE001
                last = f"{type(exc).__name__}: {exc}"
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await asyncio.wait_for(writer.wait_closed(), self._timeout)
                    except Exception:  # noqa: BLE001, S110
                        pass
            await self._pause(attempt)
        result.errors.append(
            self._err(
                f"{last} after {self._max_attempts} attempt(s); "
                f"{len(messages) - result.sent} event(s) not sent"
            )
        )


# ================================================================== factory
def sink_from_config(config: Mapping, *, sleep: Sleeper | None = None) -> SiemSink:
    """Build a sink from its stored config dict (see the module docstring for shapes).

    ``ValueError`` for an unknown ``kind``, a missing required key, or an invalid
    value; the message never includes secret values.
    """
    if not isinstance(config, Mapping):
        raise ValueError("SIEM config must be a mapping")
    kind = str(config.get("kind") or "").lower()
    common: dict[str, Any] = {"sleep": sleep}
    try:
        if kind == "splunk_hec":
            return SplunkHecSink(
                config["url"], config["token"], index=config.get("index"),
                source=config.get("source") or "novascan",
                sourcetype=config.get("sourcetype") or "novascan:finding",
                verify_tls=bool(config.get("verify_tls", True)), **common,
            )
        if kind == "syslog":
            return SyslogSink(
                config["host"], config.get("port"), protocol=config.get("protocol") or "udp",
                format=config.get("format") or "cef",
                facility=config.get("facility", "local0"),
                ca_bundle=config.get("ca_bundle"), **common,
            )
        if kind == "http_ndjson":
            headers = config.get("headers") or {}
            if not isinstance(headers, Mapping):
                raise ValueError("http_ndjson headers must be an object")
            return HttpNdjsonSink(config["url"], headers, config.get("secret"), **common)
        if kind == "elastic":
            return ElasticBulkSink(
                config["url"], config["index"], api_key=config.get("api_key"),
                username=config.get("username"), password=config.get("password"),
                verify_tls=bool(config.get("verify_tls", True)), **common,
            )
        if kind == "sentinel":
            return SentinelSink(
                config["workspace_id"], config["shared_key"],
                config.get("log_type") or "NovaScan", **common,
            )
    except KeyError as exc:
        raise ValueError(f"{kind} SIEM config missing {exc.args[0]!r}") from None
    raise ValueError(f"unknown SIEM kind {kind!r}; expected one of {KINDS}")


# ================================================================== bulk export
def export_ndjson(
    scans: list[dict],
    findings_by_scan: dict[str, list],
    *,
    since: datetime | None,
) -> Iterator[bytes]:
    """Stream NDJSON for a scheduled bulk export — one chunk per scan, in input order.

    A scan is included when ``since`` is None, or its ``finished_at`` (else
    ``started_at``) is at or after ``since`` (naive datetimes are UTC); scans with no
    timestamp are skipped when ``since`` is set. Each chunk is
    ``to_ndjson(siem_events(scan, findings_by_scan[str(scan["id"])], event="scan.export"))``.
    """
    since_dt = _parse_dt(since) if since is not None else None
    for scan in scans:
        if since_dt is not None:
            when = _parse_dt(scan.get("finished_at")) or _parse_dt(scan.get("started_at"))
            if when is None or when < since_dt:
                continue
        findings = findings_by_scan.get(str(scan.get("id")), []) or []
        yield to_ndjson(siem_events(scan, findings, event="scan.export"))


__all__ = [
    "EVENT_FIELDS",
    "KINDS",
    "SEVERITY_BAND_SCORE",
    "ElasticBulkSink",
    "HttpNdjsonSink",
    "SentinelSink",
    "SiemSink",
    "SinkResult",
    "SplunkHecSink",
    "SyslogSink",
    "export_ndjson",
    "sentinel_signature",
    "siem_events",
    "sink_from_config",
    "to_cef",
    "to_ecs",
    "to_leef",
    "to_ndjson",
]
