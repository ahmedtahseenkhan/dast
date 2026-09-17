"""Issue-tracker clients — rendering, provider wire formats, error redaction."""

from __future__ import annotations

import base64
import json

import httpx
import pytest
import respx

from integrations.trackers import (
    GitHubClient,
    GitLabClient,
    JiraClient,
    LinearClient,
    TrackerClient,
    TrackerError,
    TrackerIssue,
    cwe_url,
    is_closed_status,
    owasp_url,
    render_issue,
    to_adf,
    tracker_from_config,
)

SCAN_URL = "https://novascan.example.com/scans/s1"
FINDING = {
    "check_id": "sqli",
    "title": "SQL Injection",
    "severity": "high",
    "confidence": 0.9,
    "cwe": "CWE-89",
    "owasp": "A03:2021 Injection",
    "target_url": "https://app.example.com/search?q=1",
    "param": "q",
    "location": "query",
    "method": "GET",
    "evidence": {"payload": "' OR 1=1--", "error": "You have an error in your SQL syntax\nnear"},
    "remediation": "Use parameterised queries.",
    "fingerprint": "abcd1234abcd1234",
    "cvss_score": 8.6,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
    "curl": "curl -i -s -k 'https://app.example.com/search?q=%27%20OR%201%3D1--'",
}
TOKEN = "super-secret-token-XYZ"


# ------------------------------------------------------------- rendering
def test_render_issue_has_every_section() -> None:
    r = render_issue(FINDING, SCAN_URL)
    assert r.title == "[HIGH] SQL Injection — app.example.com/search"
    assert r.labels == ("novascan", "severity:high")
    body = r.body
    assert "**Severity:** high" in body
    assert "8.6 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N)" in body
    assert "[CWE-89](https://cwe.mitre.org/data/definitions/89.html)" in body
    assert "[A03:2021 Injection](https://owasp.org/Top10/A03_2021-Injection/)" in body
    assert "**URL:** https://app.example.com/search?q=1" in body
    assert "**Parameter:** q (query)" in body
    assert "payload: ' OR 1=1--" in body
    assert "error: You have an error in your SQL syntax near" in body  # newline flattened
    assert "Use parameterised queries." in body
    assert "curl -i -s -k" in body
    assert SCAN_URL in body
    headings = [s[0] for s in r.sections]
    assert headings == ["Summary", "Evidence", "Remediation", "Reproduction", "Source"]


def test_render_issue_without_optional_fields() -> None:
    minimal = {"title": "Missing header", "severity": "low", "target_url": "https://a.example/"}
    r = render_issue(minimal, SCAN_URL)
    assert "unscored" in r.body
    assert "Reproduction" not in r.body and "Evidence" not in r.body
    assert r.title == "[LOW] Missing header — a.example/"


def test_title_is_bounded() -> None:
    long = dict(FINDING, title="x" * 500)
    assert len(render_issue(long, SCAN_URL).title) <= 200


def test_link_helpers() -> None:
    assert cwe_url("CWE-79") == "https://cwe.mitre.org/data/definitions/79.html"
    assert cwe_url("") is None
    assert owasp_url("A05:2021 Security Misconfiguration").endswith("Security_Misconfiguration/")
    assert owasp_url("A99:2099 Unknown") == "https://owasp.org/Top10/"
    assert owasp_url("") is None


def test_adf_document_shape() -> None:
    doc = to_adf(render_issue(FINDING, SCAN_URL))
    assert doc["type"] == "doc" and doc["version"] == 1
    kinds = [n["type"] for n in doc["content"]]
    assert "heading" in kinds and "paragraph" in kinds and "codeBlock" in kinds
    # The CWE line carries a link mark.
    hrefs = [
        t["marks"][0]["attrs"]["href"]
        for n in doc["content"] if n["type"] == "paragraph"
        for t in n["content"] if t.get("marks")
    ]
    assert any(h.startswith("https://cwe.mitre.org") for h in hrefs)
    # Code sections (evidence / curl) land as codeBlocks, not paragraphs.
    code = [n["content"][0]["text"] for n in doc["content"] if n["type"] == "codeBlock"]
    assert any("curl -i" in c for c in code)


def test_is_closed_status() -> None:
    assert is_closed_status("Done") and is_closed_status("closed") and is_closed_status("Resolved")
    assert not is_closed_status("open") and not is_closed_status("In Progress")


# ------------------------------------------------------------- Jira
@respx.mock
async def test_jira_create_close_status() -> None:
    create = respx.post("https://acme.atlassian.net/rest/api/3/issue").mock(
        return_value=httpx.Response(201, json={"id": "1", "key": "SEC-42"})
    )
    respx.get("https://acme.atlassian.net/rest/api/3/issue/SEC-42").mock(
        return_value=httpx.Response(200, json={"fields": {"status": {"name": "To Do"}}})
    )
    transitions = respx.get("https://acme.atlassian.net/rest/api/3/issue/SEC-42/transitions").mock(
        return_value=httpx.Response(200, json={"transitions": [
            {"id": "11", "name": "Start", "to": {"name": "In Progress",
                                                  "statusCategory": {"key": "indeterminate"}}},
            {"id": "31", "name": "Done", "to": {"name": "Done",
                                                "statusCategory": {"key": "done"}}},
        ]})
    )
    do_transition = respx.post(
        "https://acme.atlassian.net/rest/api/3/issue/SEC-42/transitions"
    ).mock(return_value=httpx.Response(204))

    client = JiraClient("https://acme.atlassian.net/", "bot@acme.com", TOKEN, "SEC")
    assert isinstance(client, TrackerClient)
    issue = await client.create_issue(FINDING, scan_url=SCAN_URL)
    assert issue == TrackerIssue(url="https://acme.atlassian.net/browse/SEC-42", key="SEC-42")

    req = create.calls[0].request
    expected = base64.b64encode(f"bot@acme.com:{TOKEN}".encode()).decode()
    assert req.headers["Authorization"] == f"Basic {expected}"
    fields = json.loads(req.content)["fields"]
    assert fields["project"] == {"key": "SEC"} and fields["issuetype"] == {"name": "Bug"}
    assert fields["summary"].startswith("[HIGH] SQL Injection")
    assert fields["description"]["type"] == "doc"
    assert fields["labels"] == ["novascan", "severity-high"]  # no ':' in Jira labels

    assert await client.issue_status("SEC-42") == "To Do"
    await client.close_issue("SEC-42")
    assert transitions.called
    assert json.loads(do_transition.calls[0].request.content) == {"transition": {"id": "31"}}


@respx.mock
async def test_jira_close_without_done_transition_raises() -> None:
    respx.get("https://acme.atlassian.net/rest/api/3/issue/SEC-1/transitions").mock(
        return_value=httpx.Response(200, json={"transitions": [
            {"id": "11", "name": "Start", "to": {"name": "In Progress",
                                                  "statusCategory": {"key": "indeterminate"}}},
        ]})
    )
    client = JiraClient("https://acme.atlassian.net", "b@a.com", TOKEN, "SEC")
    with pytest.raises(TrackerError, match="no 'done' transition"):
        await client.close_issue("SEC-1")


# ------------------------------------------------------------- GitHub
@respx.mock
async def test_github_create_close_status() -> None:
    create = respx.post("https://api.github.com/repos/acme/app/issues").mock(
        return_value=httpx.Response(
            201, json={"number": 7, "html_url": "https://github.com/acme/app/issues/7"}
        )
    )
    get = respx.get("https://api.github.com/repos/acme/app/issues/7").mock(
        return_value=httpx.Response(200, json={"state": "open"})
    )
    patch = respx.patch("https://api.github.com/repos/acme/app/issues/7").mock(
        return_value=httpx.Response(200, json={"state": "closed"})
    )
    client = GitHubClient(TOKEN, "acme/app", labels=["security"])
    issue = await client.create_issue(FINDING, scan_url=SCAN_URL)
    assert issue.key == "7" and issue.url.endswith("/issues/7")
    req = create.calls[0].request
    assert req.headers["Authorization"] == f"Bearer {TOKEN}"
    body = json.loads(req.content)
    assert body["labels"] == ["novascan", "severity:high", "security"]
    assert "### Reproduction" in body["body"]
    assert await client.issue_status("7") == "open" and get.called
    await client.close_issue("7")
    assert json.loads(patch.calls[0].request.content)["state"] == "closed"


# ------------------------------------------------------------- GitLab
@respx.mock
async def test_gitlab_create_close_status_with_path_project() -> None:
    base = "https://gitlab.example.com/api/v4/projects/group%2Fapp/issues"
    create = respx.post(base).mock(
        return_value=httpx.Response(
            201, json={"iid": 3, "web_url": "https://gitlab.example.com/group/app/-/issues/3"}
        )
    )
    respx.get(f"{base}/3").mock(return_value=httpx.Response(200, json={"state": "opened"}))
    put = respx.put(f"{base}/3").mock(return_value=httpx.Response(200, json={"state": "closed"}))
    client = GitLabClient(TOKEN, "group/app", base_url="https://gitlab.example.com")
    issue = await client.create_issue(FINDING, scan_url=SCAN_URL)
    assert issue.key == "3"
    req = create.calls[0].request
    assert req.headers["PRIVATE-TOKEN"] == TOKEN
    assert json.loads(req.content)["labels"] == "novascan,severity:high"
    assert await client.issue_status("3") == "opened"
    await client.close_issue("3")
    assert json.loads(put.calls[0].request.content) == {"state_event": "close"}


# ------------------------------------------------------------- Linear
@respx.mock
async def test_linear_create_status_close() -> None:
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        calls.append(body)
        q = body["query"]
        if "issueCreate" in q:
            return httpx.Response(200, json={"data": {"issueCreate": {"success": True, "issue": {
                "id": "uuid-1", "identifier": "SEC-9", "url": "https://linear.app/acme/issue/SEC-9",
            }}}})
        if "issueUpdate" in q:
            return httpx.Response(200, json={"data": {"issueUpdate": {"success": True}}})
        if "team(id:" in q:
            return httpx.Response(200, json={"data": {
                "issue": {"id": "uuid-1"},
                "team": {"states": {"nodes": [
                    {"id": "st-1", "name": "Todo", "type": "unstarted"},
                    {"id": "st-2", "name": "Done", "type": "completed"},
                ]}},
            }})
        return httpx.Response(200, json={"data": {"issue": {
            "id": "uuid-1", "state": {"name": "Todo", "type": "unstarted"}}}})

    respx.post("https://api.linear.app/graphql").mock(side_effect=handler)
    client = LinearClient(TOKEN, "team-uuid")
    issue = await client.create_issue(FINDING, scan_url=SCAN_URL)
    assert issue == TrackerIssue(url="https://linear.app/acme/issue/SEC-9", key="SEC-9")
    create_vars = calls[0]["variables"]["input"]
    assert create_vars["teamId"] == "team-uuid" and create_vars["priority"] == 2  # high
    assert await client.issue_status("SEC-9") == "Todo"
    await client.close_issue("SEC-9")
    update = calls[-1]["variables"]
    assert update == {"id": "uuid-1", "input": {"stateId": "st-2"}}
    assert respx.calls[0].request.headers["Authorization"] == TOKEN


@respx.mock
async def test_linear_graphql_errors_raise_tracker_error() -> None:
    respx.post("https://api.linear.app/graphql").mock(
        return_value=httpx.Response(200, json={"errors": [{"message": "Entity not found"}]})
    )
    client = LinearClient(TOKEN, "team-uuid")
    with pytest.raises(TrackerError, match="Entity not found") as info:
        await client.issue_status("SEC-404")
    assert info.value.provider == "linear" and info.value.status == 200


# ------------------------------------------------------------- errors & redaction
@respx.mock
async def test_http_error_is_redacted_and_carries_status() -> None:
    respx.post("https://api.github.com/repos/acme/app/issues").mock(
        return_value=httpx.Response(401, json={"message": f"Bad credentials {TOKEN}"})
    )
    client = GitHubClient(TOKEN, "acme/app")
    with pytest.raises(TrackerError) as info:
        await client.create_issue(FINDING, scan_url=SCAN_URL)
    assert info.value.status == 401 and info.value.provider == "github"
    assert TOKEN not in str(info.value) and "[redacted]" in str(info.value)
    assert "HTTP 401" in str(info.value)
    assert TOKEN not in repr(client)


@respx.mock
async def test_network_error_has_no_status() -> None:
    respx.post("https://api.github.com/repos/acme/app/issues").mock(
        side_effect=httpx.ConnectError("boom")
    )
    client = GitHubClient(TOKEN, "acme/app")
    with pytest.raises(TrackerError) as info:
        await client.create_issue(FINDING, scan_url=SCAN_URL)
    assert info.value.status is None and "ConnectError" in str(info.value)


@respx.mock
async def test_jira_basic_credential_redacted_from_errors() -> None:
    basic = base64.b64encode(f"b@a.com:{TOKEN}".encode()).decode()
    respx.post("https://acme.atlassian.net/rest/api/3/issue").mock(
        return_value=httpx.Response(500, text=f"echo {basic} {TOKEN}")
    )
    client = JiraClient("https://acme.atlassian.net", "b@a.com", TOKEN, "SEC")
    with pytest.raises(TrackerError) as info:
        await client.create_issue(FINDING, scan_url=SCAN_URL)
    assert basic not in str(info.value) and TOKEN not in str(info.value)


# ------------------------------------------------------------- factory
def test_tracker_from_config_builds_each_provider() -> None:
    assert isinstance(tracker_from_config({
        "provider": "jira", "base_url": "https://x.atlassian.net", "email": "e",
        "api_token": "t", "project_key": "P",
    }), JiraClient)
    assert isinstance(tracker_from_config({"provider": "github", "token": "t", "repo": "a/b"}),
                      GitHubClient)
    assert isinstance(tracker_from_config({"provider": "gitlab", "token": "t", "project_id": 1}),
                      GitLabClient)
    assert isinstance(tracker_from_config({"provider": "linear", "api_key": "k", "team_id": "t"}),
                      LinearClient)


def test_tracker_from_config_rejects_bad_input() -> None:
    with pytest.raises(ValueError, match="unknown tracker provider"):
        tracker_from_config({"provider": "bugzilla"})
    with pytest.raises(ValueError, match="missing 'repo'"):
        tracker_from_config({"provider": "github", "token": "t"})
