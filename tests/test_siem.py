"""SIEM export — event model, CEF/LEEF/ECS formatting, sinks, config, bulk export."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
from datetime import UTC, datetime

import httpx
import pytest
import respx

from detection import Finding, Severity
from detection.cvss import from_vector
from integrations.notifications import verify_signature
from integrations.siem import (
    EVENT_FIELDS,
    ElasticBulkSink,
    HttpNdjsonSink,
    SentinelSink,
    SiemSink,
    SinkResult,
    SplunkHecSink,
    SyslogSink,
    export_ndjson,
    sentinel_signature,
    siem_events,
    sink_from_config,
    to_cef,
    to_ecs,
    to_leef,
    to_ndjson,
)
from scanner.transport import HttpTransaction

SCAN = {
    "id": "scan-1", "target": "app.example.com", "seed_url": "https://app.example.com/",
    "status": "completed", "workspace_id": "ws-9",
    "started_at": datetime(2026, 9, 17, 9, 0, tzinfo=UTC),
    "finished_at": datetime(2026, 9, 17, 10, 0, tzinfo=UTC),
}
SHARED_KEY = base64.b64encode(b"super-secret-workspace-key-bytes").decode()


async def _no_sleep(_: float) -> None:
    return None


def _finding(**kw) -> Finding:
    base = dict(
        check_id="sqli", title="SQL Injection", severity=Severity.HIGH, confidence=0.9,
        cwe="CWE-89", target_url="https://app.example.com/items?q=1", param="q",
        location="query", owasp="A03:2021-Injection", verified=True,
        evidence={"summary": "error string matched", "body": "Authorization: Bearer "
                  "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"},
    )
    base.update(kw)
    return Finding(**base)


def _events():
    return siem_events(SCAN, [_finding()], event="scan.completed")


# ================================================================== event model
def test_events_shape_and_summary() -> None:
    cvss = from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert cvss is not None
    findings = [
        _finding(cvss=cvss),
        {"check_id": "hdr", "title": "Missing HSTS", "severity": "LOW", "confidence": 1.0,
         "cwe": "CWE-319", "target_url": "https://app.example.com/", "fingerprint": "fp2",
         "status": "confirmed", "verified": False, "evidence": {"header": "absent"}},
    ]
    events = siem_events(SCAN, findings, event="scan.completed")
    assert len(events) == 3
    for ev in events:
        assert set(EVENT_FIELDS) <= set(ev)
        assert ev["timestamp"] == "2026-09-17T10:00:00.000Z"
        assert ev["scan_id"] == "scan-1" and ev["workspace_id"] == "ws-9"
        assert ev["target"] == "app.example.com" and ev["event"] == "scan.completed"
    high, low, scan = events
    assert high["event_type"] == "finding" and high["severity"] == "high"
    assert high["check_id"] == "sqli" and high["cwe"] == "CWE-89" and high["param"] == "q"
    assert high["url"] == "https://app.example.com/items?q=1"
    assert high["verified"] is True and high["status"] == "new"
    assert len(high["fingerprint"]) == 16
    assert high["severity_score"] == pytest.approx(9.8)
    assert high["cvss_vector"].startswith("CVSS:3.1/")
    assert low["severity"] == "low" and low["severity_score"] == 3.0
    assert low["status"] == "confirmed" and low["verified"] is False
    assert low["evidence_summary"] == "evidence fields: header"
    assert scan["event_type"] == "scan" and scan["severity"] == "high"
    assert scan["counts"] == {"critical": 0, "high": 1, "medium": 0, "low": 1, "info": 0,
                              "total": 2}


def test_events_carry_no_transaction_or_secrets() -> None:
    tx = HttpTransaction(
        method="GET", url="https://app.example.com/items?q=1", status_code=500,
        response_headers={}, text="SQL syntax error near SECRETBODY", elapsed_ms=1.0,
        request_headers={"X-Probe": "1"},
    )
    f = _finding(transaction=tx)
    events = siem_events(SCAN, [f], event="scan.completed")
    blob = json.dumps(events)
    assert "SECRETBODY" not in blob and "transaction" not in blob
    assert "eyJhbGciOiJIUzI1NiJ9" not in blob
    assert events[0]["evidence_summary"] == "error string matched"


def test_event_summary_is_truncated_and_masked() -> None:
    f = _finding(evidence={"detail": "token=" + "A" * 40 + " " + "x" * 400})
    ev = siem_events(SCAN, [f], event="finding.new_high")[0]
    assert len(ev["evidence_summary"]) <= 200
    assert "A" * 40 not in ev["evidence_summary"]


def test_timestamp_fallbacks() -> None:
    now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    ev = siem_events({"id": 1, "started_at": "2026-01-01T00:00:00"}, [], event="x")[0]
    assert ev["timestamp"] == "2026-01-01T00:00:00.000Z"
    ev = siem_events({"id": 1}, [], event="x", now=now)[0]
    assert ev["timestamp"] == "2026-01-02T03:04:05.000Z"
    assert ev["severity"] == "info" and ev["severity_score"] == 0.0


# ================================================================== CEF
def test_cef_header_and_extensions() -> None:
    line = to_cef(_events()[0])
    parts = line.split("|")
    assert parts[:7] == ["CEF:0", "NovaScan", "DAST", "0.1.0", "sqli", "SQL Injection", "8"]
    ext = parts[7]
    assert "request=https://app.example.com/items?q\\=1" in ext
    assert "cs1Label=cwe cs1=CWE-89" in ext
    assert "cs3Label=scanId cs3=scan-1" in ext
    assert "rt=1789639200000" in ext
    assert "cn1Label=verified cn1=1" in ext
    assert "\n" not in line


def test_cef_escaping_edge_cases() -> None:
    ev = _events()[0] | {
        "check_id": "a|b\\c",
        "title": "pipe | back\\slash\nnewline",
        "evidence_summary": "k=v \\ path\r\nline2|ok",
        "param": "=",
    }
    line = to_cef(ev)
    assert "|a\\|b\\\\c|" in line
    assert "|pipe \\| back\\\\slash newline|" in line
    assert "msg=k\\=v \\\\ path\\nline2|ok" in line
    assert "cs5=\\=" in line
    assert "\n" not in line and "\r" not in line


def test_cef_severity_bounds() -> None:
    assert to_cef({"severity_score": 99, "title": "t"}).split("|")[6] == "10"
    assert to_cef({"severity_score": -3, "title": "t"}).split("|")[6] == "0"
    assert to_cef({"severity_score": "junk", "title": "t"}).split("|")[6] == "0"
    assert to_cef({"severity_score": 9.5, "title": "t"}).split("|")[6] == "10"


# ================================================================== LEEF
def test_leef_format() -> None:
    ev = _events()[0] | {"title": "tab\there", "check_id": "x|y"}
    line = to_leef(ev)
    assert line.startswith("LEEF:2.0|NovaScan|DAST|0.1.0|x\\|y|x09|")
    attrs = dict(a.split("=", 1) for a in line.split("|x09|", 1)[1].split("\t"))
    assert attrs["sev"] == "8" and attrs["name"] == "tab here"
    assert attrs["devTime"] == "2026-09-17T10:00:00.000Z"
    assert attrs["verified"] == "true" and attrs["cwe"] == "CWE-89"
    info = to_leef({"severity_score": 0, "event_type": "scan"})
    assert "\tsev=1" in info or "|sev=1" in info


# ================================================================== ECS / NDJSON
def test_ecs_document() -> None:
    finding, scan = _events()
    doc = to_ecs(finding)
    assert doc["@timestamp"] == "2026-09-17T10:00:00.000Z"
    assert doc["event"]["kind"] == "alert"
    assert doc["event"]["category"] == ["vulnerability"]
    assert doc["event"]["type"] == ["info"] and doc["event"]["severity"] == 8
    assert doc["vulnerability"]["id"] == "CWE-89"
    assert doc["vulnerability"]["category"] == ["A03:2021-Injection", "CWE-89"]
    assert doc["vulnerability"]["severity"] == "High"
    assert doc["vulnerability"]["reference"] == "https://cwe.mitre.org/data/definitions/89.html"
    assert doc["url"]["full"] == "https://app.example.com/items?q=1"
    assert doc["rule"]["id"] == "sqli"
    assert doc["observer"]["vendor"] == "NovaScan" and doc["observer"]["product"] == "DAST"
    assert doc["labels"]["scan_id"] == "scan-1" and doc["labels"]["verified"] == "true"
    assert all(isinstance(v, str) for v in doc["labels"].values())
    sdoc = to_ecs(scan)
    assert sdoc["event"]["kind"] == "event" and "vulnerability" not in sdoc
    assert sdoc["novascan"]["counts"]["total"] == 1


def test_ndjson() -> None:
    raw = to_ndjson([{"b": 1, "a": "ü"}, {"c": None}])
    assert raw == '{"a":"ü","b":1}\n{"c":null}\n'.encode()
    assert to_ndjson([]) == b""


# ================================================================== HTTP sinks
@respx.mock
async def test_splunk_hec_batches_and_auth() -> None:
    route = respx.post("https://splunk.local:8088/services/collector/event").mock(
        return_value=httpx.Response(200, json={"text": "Success", "code": 0})
    )
    sink = SplunkHecSink("https://splunk.local:8088", "hec-token-123", index="sec",
                         batch_size=2, sleep=_no_sleep)
    events = siem_events(SCAN, [_finding(), _finding(param="p")], event="scan.completed")
    result = await sink.send(events)
    assert result == SinkResult(3, [])
    assert route.call_count == 2
    req = route.calls[0].request
    assert req.headers["Authorization"] == "Splunk hec-token-123"
    lines = [json.loads(x) for x in req.content.decode().splitlines()]
    assert len(lines) == 2
    assert lines[0]["index"] == "sec" and lines[0]["sourcetype"] == "novascan:finding"
    assert lines[0]["time"] == 1789639200.0 and lines[0]["event"]["check_id"] == "sqli"
    assert "hec-token-123" not in repr(sink)


@respx.mock
async def test_splunk_retries_5xx_then_succeeds() -> None:
    route = respx.post("https://splunk.local/services/collector/event").mock(
        side_effect=[httpx.Response(503), httpx.ConnectError("boom"),
                     httpx.Response(200, json={"code": 0})]
    )
    sleeps: list[float] = []

    async def sleep(s: float) -> None:
        sleeps.append(s)

    sink = SplunkHecSink("https://splunk.local/services/collector/event", "tok-abc",
                         sleep=sleep)
    result = await sink.send(_events())
    assert result.sent == 2 and result.ok
    assert route.call_count == 3 and sleeps == [0.5, 1.0]


@respx.mock
async def test_splunk_4xx_is_final_and_redacted() -> None:
    route = respx.post("https://splunk.local/services/collector/event").mock(
        return_value=httpx.Response(403)
    )
    sink = SplunkHecSink("https://splunk.local", "tok-abc", sleep=_no_sleep)
    result = await sink.send(_events())
    assert route.call_count == 1
    assert result.sent == 0 and result.errors == ["splunk_hec: HTTP 403"]


@respx.mock
async def test_splunk_hec_error_code_and_network_redaction() -> None:
    respx.post("https://splunk.local/services/collector/event").mock(
        side_effect=httpx.ConnectError("could not connect with token tok-abc-secret")
    )
    sink = SplunkHecSink("https://splunk.local", "tok-abc-secret", sleep=_no_sleep)
    result = await sink.send(_events())
    assert result.sent == 0 and len(result.errors) == 1
    assert "tok-abc-secret" not in result.errors[0]
    assert "after 3 attempt(s)" in result.errors[0]


@respx.mock
async def test_http_ndjson_signed() -> None:
    route = respx.post("https://collector.local/ingest").mock(return_value=httpx.Response(202))
    sink = HttpNdjsonSink("https://collector.local/ingest", {"X-Tenant": "acme"},
                          secret="whsec-1", sleep=_no_sleep)
    result = await sink.send(_events())
    assert result == SinkResult(2, [])
    req = route.calls[0].request
    assert req.headers["Content-Type"] == "application/x-ndjson"
    assert req.headers["X-Tenant"] == "acme"
    assert verify_signature("whsec-1", req.content, req.headers["X-NovaScan-Signature"])
    assert len(req.content.decode().splitlines()) == 2
    assert "whsec-1" not in repr(sink)


@respx.mock
async def test_http_ndjson_unsigned_and_empty() -> None:
    route = respx.post("https://collector.local/ingest").mock(return_value=httpx.Response(200))
    sink = HttpNdjsonSink("https://collector.local/ingest")
    assert await sink.send([]) == SinkResult(0, [])
    await sink.send(_events())
    assert "X-NovaScan-Signature" not in route.calls[0].request.headers


@respx.mock
async def test_elastic_bulk_ecs_and_partial_errors() -> None:
    route = respx.post("https://es.local:9200/_bulk").mock(
        return_value=httpx.Response(200, json={
            "errors": True,
            "items": [
                {"create": {"status": 201}},
                {"create": {"status": 400, "error": {"type": "mapper_parsing_exception",
                                                     "reason": "bad"}}},
            ],
        })
    )
    sink = ElasticBulkSink("https://es.local:9200/", "novascan-findings", api_key="es-key-xyz",
                           sleep=_no_sleep)
    result = await sink.send(_events())
    assert result.sent == 1
    assert result.errors == [
        "elastic: 1 of 2 document(s) rejected (mapper_parsing_exception)"
    ]
    req = route.calls[0].request
    assert req.headers["Authorization"] == "ApiKey es-key-xyz"
    lines = [json.loads(x) for x in req.content.decode().splitlines()]
    assert lines[0] == {"create": {"_index": "novascan-findings"}}
    assert lines[1]["event"]["kind"] == "alert" and lines[1]["rule"]["id"] == "sqli"
    assert "es-key-xyz" not in repr(sink)


@respx.mock
async def test_elastic_basic_auth_success() -> None:
    route = respx.post("https://es.local/_bulk").mock(
        return_value=httpx.Response(200, json={"errors": False, "items": []})
    )
    sink = ElasticBulkSink("https://es.local", "logs-novascan", username="elastic",
                           password="pw-secret")
    assert (await sink.send(_events())).sent == 2
    expected = base64.b64encode(b"elastic:pw-secret").decode()
    assert route.calls[0].request.headers["Authorization"] == f"Basic {expected}"


def test_sentinel_signature_matches_documented_algorithm() -> None:
    date = "Thu, 17 Sep 2026 10:00:00 GMT"
    sig = sentinel_signature("0f0e0d0c-aaaa-bbbb-cccc-111122223333", SHARED_KEY, date, 42)
    string = f"POST\n42\napplication/json\nx-ms-date:{date}\n/api/logs"
    digest = hmac.new(base64.b64decode(SHARED_KEY), string.encode(), hashlib.sha256).digest()
    assert sig == (
        "SharedKey 0f0e0d0c-aaaa-bbbb-cccc-111122223333:" + base64.b64encode(digest).decode()
    )


@respx.mock
async def test_sentinel_sink() -> None:
    ws = "0f0e0d0c-aaaa-bbbb-cccc-111122223333"
    route = respx.post(
        f"https://{ws}.ods.opinsights.azure.com/api/logs", params={"api-version": "2016-04-01"}
    ).mock(return_value=httpx.Response(200))
    clock = lambda: datetime(2026, 9, 17, 10, 0, tzinfo=UTC)  # noqa: E731
    sink = SentinelSink(ws, SHARED_KEY, "NovaScanFindings", clock=clock, sleep=_no_sleep)
    result = await sink.send(_events())
    assert result == SinkResult(2, [])
    req = route.calls[0].request
    assert req.headers["Log-Type"] == "NovaScanFindings"
    assert req.headers["x-ms-date"] == "Thu, 17 Sep 2026 10:00:00 GMT"
    assert req.headers["time-generated-field"] == "timestamp"
    assert req.headers["Authorization"] == sentinel_signature(
        ws, SHARED_KEY, "Thu, 17 Sep 2026 10:00:00 GMT", len(req.content)
    )
    rows = json.loads(req.content)
    assert isinstance(rows, list) and rows[1]["event_type"] == "scan"
    assert isinstance(rows[1]["counts"], str)
    assert SHARED_KEY not in repr(sink)


@respx.mock
async def test_sentinel_error_never_contains_key() -> None:
    ws = "0f0e0d0c-aaaa-bbbb-cccc-111122223333"
    respx.post(url__startswith=f"https://{ws}.ods.opinsights.azure.com/").mock(
        side_effect=httpx.ReadTimeout(f"timeout {SHARED_KEY}")
    )
    result = await SentinelSink(ws, SHARED_KEY, sleep=_no_sleep).send(_events())
    assert result.sent == 0 and SHARED_KEY not in result.errors[0]


# ================================================================== syslog
async def test_syslog_tcp_octet_counting() -> None:
    received = bytearray()
    done = asyncio.Event()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        received.extend(await reader.read())
        writer.close()
        done.set()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        sink = SyslogSink("127.0.0.1", port, protocol="tcp", format="cef",
                          facility="local4", hostname="scanner-01")
        result = await sink.send(_events())
        assert result == SinkResult(2, [])
        await asyncio.wait_for(done.wait(), 5)
    finally:
        server.close()
        await server.wait_closed()

    data = bytes(received)
    frames = []
    while data:
        length, _, rest = data.partition(b" ")
        n = int(length)
        frames.append(rest[:n])
        data = rest[n:]
    assert len(frames) == 2
    first = frames[0].decode()
    # local4 (20) * 8 + err (3) = 163 for a high finding.
    assert first.startswith("<163>1 2026-09-17T10:00:00.000Z scanner-01 novascan - finding - ")
    assert first.endswith(to_cef(_events()[0]))
    # The summary carries the scan's max severity ("high"), so err as well.
    assert frames[1].decode().startswith(
        "<163>1 2026-09-17T10:00:00.000Z scanner-01 novascan - scan - CEF:0|"
    )


async def test_syslog_udp_leef() -> None:
    loop = asyncio.get_running_loop()
    got: asyncio.Queue[bytes] = asyncio.Queue()

    class Proto(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr) -> None:
            got.put_nowait(data)

    transport, _ = await loop.create_datagram_endpoint(Proto, local_addr=("127.0.0.1", 0))
    port = transport.get_extra_info("sockname")[1]
    try:
        sink = SyslogSink("127.0.0.1", port, protocol="udp", format="leef", facility=1,
                          hostname="h")
        result = await sink.send(_events())
        assert result == SinkResult(2, [])
        first = await asyncio.wait_for(got.get(), 5)
        await asyncio.wait_for(got.get(), 5)
    finally:
        transport.close()
    text = first.decode()
    assert text.startswith("<11>1 2026-09-17T10:00:00.000Z h novascan - finding - LEEF:2.0|")
    assert not text[:6].isdigit()  # no octet-count framing on UDP


async def test_syslog_tcp_connection_refused_is_reported() -> None:
    server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    server.close()
    await server.wait_closed()
    sleeps: list[float] = []

    async def sleep(s: float) -> None:
        sleeps.append(s)

    sink = SyslogSink("127.0.0.1", port, protocol="tcp", sleep=sleep, timeout=2)
    result = await sink.send(_events())
    assert result.sent == 0 and len(result.errors) == 1
    assert "after 3 attempt(s)" in result.errors[0] and "2 event(s) not sent" in result.errors[0]
    assert sleeps == [0.5, 1.0]


def test_syslog_validation_and_defaults() -> None:
    assert SyslogSink("siem", protocol="tls").port == 6514
    assert SyslogSink("siem").port == 514
    assert SyslogSink("siem", facility="LOCAL7").facility == 23
    for kw in (
        {"protocol": "http"}, {"format": "json"}, {"facility": "nope"}, {"facility": 24},
        {"port": 0}, {"port": True}, {"ca_bundle": "/x.pem"},
    ):
        with pytest.raises(ValueError):
            SyslogSink("siem", **kw)
    with pytest.raises(ValueError):
        SyslogSink("bad host")


# ================================================================== config
def test_sink_from_config_all_kinds() -> None:
    sinks = [
        sink_from_config({"kind": "splunk_hec", "url": "https://s:8088", "token": "t0k"}),
        sink_from_config({"kind": "syslog", "host": "siem", "protocol": "tcp"}),
        sink_from_config({"kind": "http_ndjson", "url": "https://c/x", "secret": "s"}),
        sink_from_config({"kind": "elastic", "url": "https://es", "index": "novascan"}),
        sink_from_config({"kind": "sentinel", "workspace_id": "0f0e0d0c-aaaa-bbbb",
                          "shared_key": SHARED_KEY}),
    ]
    kinds = [s.kind for s in sinks]
    assert kinds == ["splunk_hec", "syslog", "http_ndjson", "elastic", "sentinel"]
    assert all(isinstance(s, SiemSink) for s in sinks)
    assert sinks[0].url == "https://s:8088/services/collector/event"


@pytest.mark.parametrize(
    "config",
    [
        {},
        {"kind": "kafka"},
        {"kind": "splunk_hec", "url": "https://s"},
        {"kind": "splunk_hec", "url": "ftp://s", "token": "t"},
        {"kind": "splunk_hec", "url": "https://user:pw@s", "token": "t"},
        {"kind": "syslog"},
        {"kind": "http_ndjson", "url": "https://c", "headers": {"X": "a\r\nb"}},
        {"kind": "http_ndjson", "url": "https://c", "headers": ["x"]},
        {"kind": "elastic", "url": "https://es", "index": "Bad Index"},
        {"kind": "elastic", "url": "https://es", "index": "i", "api_key": "k", "username": "u",
         "password": "p"},
        {"kind": "elastic", "url": "https://es", "index": "i", "username": "u"},
        {"kind": "sentinel", "workspace_id": "evil.com/x", "shared_key": SHARED_KEY},
        {"kind": "sentinel", "workspace_id": "0f0e0d0c-aaaa", "shared_key": "not base64!!"},
        {"kind": "sentinel", "workspace_id": "0f0e0d0c-aaaa", "shared_key": SHARED_KEY,
         "log_type": "bad-type"},
    ],
)
def test_sink_from_config_rejects(config) -> None:
    with pytest.raises(ValueError) as exc:
        sink_from_config(config)
    assert "pw" not in str(exc.value) and SHARED_KEY not in str(exc.value)


# ================================================================== bulk export
def test_export_ndjson_streams_filtered_scans() -> None:
    scans = [
        {"id": "old", "target": "a", "finished_at": datetime(2026, 1, 1, tzinfo=UTC)},
        {"id": "new", "target": "b", "finished_at": "2026-09-01T00:00:00+00:00"},
        {"id": "running", "target": "c", "started_at": datetime(2026, 9, 2)},
        {"id": "undated", "target": "d"},
    ]
    findings = {"new": [_finding()], "running": []}
    chunks = list(export_ndjson(scans, findings, since=datetime(2026, 6, 1, tzinfo=UTC)))
    assert len(chunks) == 2
    rows = [json.loads(line) for c in chunks for line in c.decode().splitlines()]
    assert [r["scan_id"] for r in rows] == ["new", "new", "running"]
    assert all(r["event"] == "scan.export" for r in rows)

    everything = export_ndjson(scans, findings, since=None)
    assert iter(everything) is everything  # a generator, streamable
    assert len(list(everything)) == 4
