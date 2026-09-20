"""Attack-surface diff API: GET /scans/{id}/report/surface-diff(.html).

Mirrors the finding-diff route — picks the baseline the way the finding diff does
(most recent earlier completed scan of the same target), converts each scan's
discovered inputs to templated surface entries, and reports added/removed/unchanged."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from scanner.inputs import InjectableInput, InputLocation


@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    return TestClient(apimain.app)


def _completed_scan_with_inputs(inputs: list[InjectableInput]) -> str:
    st = apimain.state
    record = st.create_scan("https://app.example.com/a")
    st.repo.update_scan(record.id, status="completed")
    st.repo.save_inputs(record.id, inputs)
    return record.id


def test_surface_diff_added_removed_unchanged(client) -> None:  # type: ignore[no-untyped-def]
    baseline = _completed_scan_with_inputs([
        InjectableInput(
            url="https://app.example.com/users/1", method="GET",
            location=InputLocation.QUERY, name="q",
        ),
        InjectableInput(
            url="https://app.example.com/old", method="GET",
            location=InputLocation.QUERY, name="p",
        ),
    ])
    current = _completed_scan_with_inputs([
        # /users/1 and /users/2 template to /users/{id} → unchanged.
        InjectableInput(
            url="https://app.example.com/users/2", method="GET",
            location=InputLocation.QUERY, name="q",
        ),
        InjectableInput(
            url="https://app.example.com/new", method="POST",
            location=InputLocation.BODY, name="x",
        ),
    ])

    r = client.get(f"/scans/{current}/report/surface-diff")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["baseline_scan_id"] == baseline
    assert body["summary"]["added"] == 1 and body["summary"]["unchanged"] == 1
    assert body["summary"]["removed"] == 1
    added = body["added"][0]
    assert added["method"] == "POST" and added["url_template"].endswith("/new")

    html = client.get(f"/scans/{current}/report/surface-diff.html")
    assert html.status_code == 200 and "surface-diff" in html.text


def test_surface_diff_explicit_baseline(client) -> None:  # type: ignore[no-untyped-def]
    baseline = _completed_scan_with_inputs([])
    current = _completed_scan_with_inputs([
        InjectableInput(
            url="https://app.example.com/x", method="GET",
            location=InputLocation.QUERY, name="a",
        ),
    ])
    r = client.get(f"/scans/{current}/report/surface-diff?baseline={baseline}")
    assert r.status_code == 200
    assert r.json()["summary"]["added"] == 1


def test_surface_diff_unknown_scan_404(client) -> None:  # type: ignore[no-untyped-def]
    assert client.get("/scans/nope/report/surface-diff").status_code == 404
