"""Active file-upload check — fake-prober logic tests + real multipart plumbing."""

from __future__ import annotations

import re

import httpx
import respx

from detection.checks import FileUploadCheck
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeManager
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

UPLOAD = InjectableInput(
    url="https://app.example.com/upload",
    method="POST",
    location=InputLocation.FILE,
    name="uploaded",
    siblings={"Upload": "Upload", "MAX_FILE_SIZE": "100000"},
)


def _tx(url: str, text: str, status: int = 200) -> HttpTransaction:
    return HttpTransaction("GET", url, status, {"content-type": "text/html"}, text, 1.0)


class _AcceptingProber:
    """Simulates a vulnerable uploader: stores the file and serves it back."""

    def __init__(self, *, execute: bool = False) -> None:
        self._store: dict[str, str] = {}
        self._execute = execute

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if probe.files:
            (filename, body, _ctype) = probe.files["uploaded"]
            self._store[filename] = body
            text = f"Uploaded! stored at ../../hackable/uploads/{filename}"
            return ProbeResult(probe, _tx(probe.url, text))
        # GET retrieval
        for filename, body in self._store.items():
            if probe.url.endswith(filename):
                marker = filename.rsplit(".", 1)[0]
                served = marker if self._execute else body  # execution strips <?php
                return ProbeResult(probe, _tx(probe.url, served))
        return ProbeResult(probe, _tx(probe.url, "not found", status=404))


class _RejectingProber:
    """A correct uploader: rejects the file, nothing retrievable."""

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if probe.files:
            return ProbeResult(probe, _tx(probe.url, "Your image was not uploaded.", status=200))
        return ProbeResult(probe, _tx(probe.url, "not found", status=404))


async def test_unrestricted_upload_detected() -> None:
    findings = await FileUploadCheck().run(UPLOAD, _AcceptingProber())
    assert findings
    f = findings[0]
    assert f.check_id == "file-upload"
    assert f.severity == "high"
    assert f.title == "Arbitrary file upload"
    assert f.evidence["retrieved_from"].endswith(f.evidence["uploaded_as"])


async def test_upload_execution_escalates_to_critical() -> None:
    findings = await FileUploadCheck().run(UPLOAD, _AcceptingProber(execute=True))
    assert findings and findings[0].severity == "critical"
    assert "code execution" in findings[0].title


async def test_correct_uploader_yields_nothing() -> None:
    assert await FileUploadCheck().run(UPLOAD, _RejectingProber()) == []


def test_applies_only_to_file_inputs() -> None:
    check = FileUploadCheck()
    assert check.applies_to(UPLOAD)
    text_input = InjectableInput(
        url="https://app.example.com/x", method="POST", location=InputLocation.BODY, name="q"
    )
    assert not check.applies_to(text_input)


@respx.mock
async def test_multipart_plumbing_end_to_end(manager: ScopeManager) -> None:
    """Confirms ProbeRequest.files actually rides as multipart through the executor."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    store: dict[str, str] = {}

    def on_upload(request: httpx.Request) -> httpx.Response:
        body = request.content.decode("latin-1")
        m = re.search(r'filename="([^"]+)"', body)
        assert "multipart/form-data" in request.headers.get("content-type", "")
        assert m, "file part missing from multipart body"
        store[m.group(1)] = body
        return httpx.Response(200, text=f"stored at ../../hackable/uploads/{m.group(1)}")

    def on_get(request: httpx.Request) -> httpx.Response:
        fn = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, text=store.get(fn, "missing"))

    respx.post(host="app.example.com", path="/upload").mock(side_effect=on_upload)
    respx.get(host="app.example.com", path__regex=r"/hackable/uploads/.+").mock(side_effect=on_get)

    async with GuardedHttpEngine(manager) as engine:
        findings = await FileUploadCheck().run(UPLOAD, Executor(engine))

    assert findings and findings[0].check_id == "file-upload"
