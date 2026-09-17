"""Issue-tracker export — one finding becomes one ticket in Jira / GitHub / GitLab / Linear.

Every client implements the :class:`TrackerClient` protocol (``create_issue``,
``close_issue``, ``issue_status``) over the provider's public API, and all of them
render the ticket through :func:`render_issue` so a finding reads the same wherever
it lands: title, severity + CVSS, CWE / OWASP links, location, evidence summary,
remediation, a ``curl`` reproduction when the payload carries one, and a backlink to
the scan in NovaScan.

Input is the finding *as a dict* (the API's ``FindingOut`` shape, optionally plus
``curl`` / ``first_seen`` / ``status``), not the ``Finding`` dataclass, so the API
can pass stored rows straight through and this module has no dependency on the
detection layer.

Credentials are never logged and never appear in error messages: every failure is a
:class:`TrackerError` whose message has had the client's secrets redacted, and whose
``status`` carries the HTTP status (``None`` for network errors). Instantiate a
client with :func:`tracker_from_config` from the JSON the API stores.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable
from urllib.parse import quote, urlsplit

import httpx

_DEFAULT_TIMEOUT = 15.0
_MAX_SNIPPET = 200
_MAX_EVIDENCE_KEYS = 12
_MAX_EVIDENCE_VALUE = 400
_MAX_TITLE = 200

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

# OWASP Top 10 (2021) slugs for linkable category ids.
_OWASP_2021_SLUGS = {
    "A01": "A01_2021-Broken_Access_Control",
    "A02": "A02_2021-Cryptographic_Failures",
    "A03": "A03_2021-Injection",
    "A04": "A04_2021-Insecure_Design",
    "A05": "A05_2021-Security_Misconfiguration",
    "A06": "A06_2021-Vulnerable_and_Outdated_Components",
    "A07": "A07_2021-Identification_and_Authentication_Failures",
    "A08": "A08_2021-Software_and_Data_Integrity_Failures",
    "A09": "A09_2021-Security_Logging_and_Monitoring_Failures",
    "A10": "A10_2021-Server-Side_Request_Forgery_%28SSRF%29",
}

#: Provider status strings that mean "the ticket is finished".
_CLOSED_STATUSES = frozenset(
    {"closed", "done", "resolved", "completed", "canceled", "cancelled", "won't do", "wont do"}
)


class TrackerError(Exception):
    """A tracker call failed. ``status`` is the HTTP status, or None for network errors."""

    def __init__(self, message: str, *, status: int | None = None, provider: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.provider = provider


@dataclass(frozen=True)
class TrackerIssue:
    url: str
    key: str


@dataclass(frozen=True)
class RenderedIssue:
    """Provider-neutral ticket content. ``sections`` are ``(heading, text, is_code)``."""

    title: str
    body: str  # Markdown
    labels: tuple[str, ...]
    sections: tuple[tuple[str, str, bool], ...]


@runtime_checkable
class TrackerClient(Protocol):
    provider: str

    async def create_issue(self, finding_payload: dict, *, scan_url: str) -> TrackerIssue: ...

    async def close_issue(self, key: str) -> None: ...

    async def issue_status(self, key: str) -> str: ...


def is_closed_status(status: str) -> bool:
    """Whether a provider status string (from :meth:`issue_status`) means finished."""
    return (status or "").strip().lower() in _CLOSED_STATUSES


# ================================================================== rendering
def cwe_url(cwe: str) -> str | None:
    m = re.search(r"(\d+)", cwe or "")
    return f"https://cwe.mitre.org/data/definitions/{m.group(1)}.html" if m else None


def owasp_url(owasp: str) -> str | None:
    m = re.match(r"\s*(A\d{2}):2021", owasp or "")
    slug = _OWASP_2021_SLUGS.get(m.group(1)) if m else None
    if slug:
        return f"https://owasp.org/Top10/{slug}/"
    return "https://owasp.org/Top10/" if owasp else None


def severity_labels(severity: str) -> tuple[str, ...]:
    sev = (severity or "info").lower()
    return ("novascan", f"severity:{sev}")


def _location(payload: dict) -> str:
    url = str(payload.get("target_url") or "")
    try:
        parts = urlsplit(url)
        return f"{parts.netloc}{parts.path or '/'}"
    except ValueError:
        return url


def issue_title(payload: dict) -> str:
    sev = str(payload.get("severity") or "info").upper()
    title = str(payload.get("title") or payload.get("check_id") or "Finding")
    text = f"[{sev}] {title} — {_location(payload)}"
    return text if len(text) <= _MAX_TITLE else text[: _MAX_TITLE - 1] + "…"


def _evidence_lines(evidence: Any) -> list[str]:
    if not isinstance(evidence, dict) or not evidence:
        return []
    lines: list[str] = []
    for i, (k, v) in enumerate(evidence.items()):
        if i >= _MAX_EVIDENCE_KEYS:
            lines.append(f"… {len(evidence) - _MAX_EVIDENCE_KEYS} more field(s) in the report")
            break
        text = v if isinstance(v, str) else json.dumps(v, default=str, ensure_ascii=False)
        text = text.replace("\n", " ")
        if len(text) > _MAX_EVIDENCE_VALUE:
            text = text[:_MAX_EVIDENCE_VALUE] + "…"
        lines.append(f"{k}: {text}")
    return lines


def render_issue(finding_payload: dict, scan_url: str) -> RenderedIssue:
    """Build the ticket title, Markdown body, labels and neutral sections."""
    p = finding_payload
    sev = str(p.get("severity") or "info").lower()
    score = p.get("cvss_score")
    vector = p.get("cvss_vector") or ""
    cvss = "unscored"
    if score:
        cvss = f"{float(score):.1f}" + (f" ({vector})" if vector else "")
    cwe = str(p.get("cwe") or "")
    owasp = str(p.get("owasp") or "")
    cwe_link = cwe_url(cwe)
    owasp_link = owasp_url(owasp)

    summary_lines = [f"Severity: {sev}", f"CVSS v3.1: {cvss}"]
    if cwe:
        summary_lines.append(f"CWE: {cwe}" + (f" — {cwe_link}" if cwe_link else ""))
    if owasp:
        summary_lines.append(f"OWASP: {owasp}" + (f" — {owasp_link}" if owasp_link else ""))
    summary_lines.append(f"URL: {p.get('target_url') or '-'}")
    if p.get("method"):
        summary_lines.append(f"Method: {p['method']}")
    if p.get("param"):
        loc = f" ({p['location']})" if p.get("location") else ""
        summary_lines.append(f"Parameter: {p['param']}{loc}")
    if p.get("fingerprint"):
        summary_lines.append(f"Fingerprint: {p['fingerprint']}")
    if p.get("first_seen"):
        summary_lines.append(f"First seen: {p['first_seen']}")

    sections: list[tuple[str, str, bool]] = [("Summary", "\n".join(summary_lines), False)]
    ev = _evidence_lines(p.get("evidence"))
    if ev:
        sections.append(("Evidence", "\n".join(ev), True))
    if p.get("remediation"):
        sections.append(("Remediation", str(p["remediation"]), False))
    curl = p.get("curl") or p.get("reproduction") or p.get("reproduction_command")
    if curl:
        sections.append(("Reproduction", str(curl), True))
    sections.append(("Source", f"Opened by NovaScan from scan {scan_url}", False))

    md: list[str] = []
    for heading, text, is_code in sections:
        md.append(f"### {heading}")
        if is_code:
            md.append("```\n" + text.replace("```", "` ` `") + "\n```")
        elif heading == "Summary":
            md.append(
                "\n".join(
                    _md_summary_line(line, cwe_link, owasp_link) for line in text.splitlines()
                )
            )
        else:
            md.append(text)
        md.append("")
    body = "\n".join(md).rstrip() + "\n"
    return RenderedIssue(
        title=issue_title(p),
        body=body,
        labels=severity_labels(sev),
        sections=tuple(sections),
    )


def _md_summary_line(line: str, cwe_link: str | None, owasp_link: str | None) -> str:
    key, _, value = line.partition(": ")
    if key == "CWE" and cwe_link:
        label = value.split(" — ")[0]
        return f"**CWE:** [{label}]({cwe_link})"
    if key == "OWASP" and owasp_link:
        label = value.split(" — ")[0]
        return f"**OWASP:** [{label}]({owasp_link})"
    return f"**{key}:** {value}" if value else line


def to_adf(rendered: RenderedIssue) -> dict[str, Any]:
    """Atlassian Document Format for Jira Cloud REST v3 descriptions."""
    content: list[dict[str, Any]] = []
    for heading, text, is_code in rendered.sections:
        content.append(
            {"type": "heading", "attrs": {"level": 3},
             "content": [{"type": "text", "text": heading}]}
        )
        if is_code:
            content.append({"type": "codeBlock", "content": [{"type": "text", "text": text}]})
            continue
        for line in text.splitlines():
            if not line.strip():
                continue
            content.append({"type": "paragraph", "content": _adf_inline(line)})
    return {"type": "doc", "version": 1, "content": content}


def _adf_inline(line: str) -> list[dict[str, Any]]:
    """Turn ``Key: value — https://link`` into text + link marks; plain text otherwise."""
    nodes: list[dict[str, Any]] = []
    m = re.match(r"^(.*?)(https?://\S+)$", line)
    if m:
        prefix, url = m.group(1).replace(" — ", " "), m.group(2)
        if prefix:
            nodes.append({"type": "text", "text": prefix})
        nodes.append(
            {"type": "text", "text": url, "marks": [{"type": "link", "attrs": {"href": url}}]}
        )
        return nodes
    return [{"type": "text", "text": line}]


# ================================================================== HTTP base
def _redact(text: str, secrets: tuple[str, ...]) -> str:
    for s in secrets:
        if s:
            text = text.replace(s, "[redacted]")
    return text


class _HttpTracker:
    """Shared request/error plumbing. Subclasses set ``provider`` and ``_secrets``."""

    provider = ""

    def __init__(self, *, timeout: float = _DEFAULT_TIMEOUT) -> None:
        self._timeout = timeout
        self._secrets: tuple[str, ...] = ()

    def _headers(self) -> dict[str, str]:
        return {"Accept": "application/json", "User-Agent": "NovaScan"}

    def _fail(self, message: str, *, status: int | None) -> TrackerError:
        return TrackerError(
            f"{self.provider}: {_redact(message, self._secrets)}",
            status=status, provider=self.provider,
        )

    async def _request(
        self,
        method: str,
        url: str,
        *,
        json_body: dict | None = None,
        params: dict | None = None,
        ok: tuple[int, ...] = (200, 201, 204),
    ) -> Any:
        """Send one request; return the decoded JSON (or None). Raises TrackerError."""
        path = urlsplit(url).path
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.request(
                    method, url, headers=self._headers(), json=json_body, params=params
                )
        except httpx.HTTPError as exc:
            raise self._fail(f"{type(exc).__name__} calling {method} {path}", status=None) from exc
        if resp.status_code not in ok:
            snippet = resp.text[:_MAX_SNIPPET].replace("\n", " ")
            raise self._fail(
                f"HTTP {resp.status_code} from {method} {path}: {snippet}", status=resp.status_code
            )
        if not resp.content:
            return None
        try:
            return resp.json()
        except ValueError:
            raise self._fail(
                f"non-JSON response from {method} {path}", status=resp.status_code
            ) from None

    def __repr__(self) -> str:  # never leak secrets via repr/logging
        return f"<{type(self).__name__} provider={self.provider!r}>"


# ================================================================== Jira Cloud
class JiraClient(_HttpTracker):
    """Jira Cloud REST v3. ``base_url`` is the site, e.g. ``https://acme.atlassian.net``."""

    provider = "jira"

    def __init__(
        self,
        base_url: str,
        email: str,
        api_token: str,
        project_key: str,
        issue_type: str = "Bug",
        *,
        labels: tuple[str, ...] | list[str] = (),
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        super().__init__(timeout=timeout)
        self._base = base_url.rstrip("/")
        self._project = project_key
        self._issue_type = issue_type
        self._extra_labels = tuple(labels)
        self._basic = base64.b64encode(f"{email}:{api_token}".encode()).decode()
        self._secrets = (api_token, self._basic)

    def _headers(self) -> dict[str, str]:
        return {**super()._headers(), "Authorization": f"Basic {self._basic}",
                "Content-Type": "application/json"}

    def _api(self, path: str) -> str:
        return f"{self._base}/rest/api/3{path}"

    async def create_issue(self, finding_payload: dict, *, scan_url: str) -> TrackerIssue:
        rendered = render_issue(finding_payload, scan_url)
        # Jira labels may not contain spaces; ours don't.
        labels = [lbl.replace(":", "-") for lbl in (*rendered.labels, *self._extra_labels)]
        body = {
            "fields": {
                "project": {"key": self._project},
                "issuetype": {"name": self._issue_type},
                "summary": rendered.title[:255],
                "description": to_adf(rendered),
                "labels": labels,
            }
        }
        data = await self._request("POST", self._api("/issue"), json_body=body)
        key = str((data or {}).get("key") or "")
        if not key:
            raise self._fail("issue created but no key in response", status=201)
        return TrackerIssue(url=f"{self._base}/browse/{key}", key=key)

    async def issue_status(self, key: str) -> str:
        data = await self._request(
            "GET", self._api(f"/issue/{quote(key, safe='')}"), params={"fields": "status"}
        )
        return str(((data or {}).get("fields") or {}).get("status", {}).get("name") or "")

    async def close_issue(self, key: str) -> None:
        url = self._api(f"/issue/{quote(key, safe='')}/transitions")
        data = await self._request("GET", url)
        transitions = (data or {}).get("transitions") or []
        chosen = None
        for t in transitions:
            to = t.get("to") or {}
            category = ((to.get("statusCategory") or {}).get("key") or "").lower()
            if category == "done" or is_closed_status(to.get("name") or t.get("name") or ""):
                chosen = t
                if (to.get("name") or "").lower() == "done":
                    break
        if chosen is None:
            raise self._fail(
                f"no 'done' transition available for {key} "
                f"(have: {', '.join(t.get('name', '?') for t in transitions) or 'none'})",
                status=None,
            )
        await self._request("POST", url, json_body={"transition": {"id": chosen["id"]}})


# ================================================================== GitHub
class GitHubClient(_HttpTracker):
    """GitHub Issues. ``repo`` is ``owner/name``; ``token`` a PAT with ``issues:write``."""

    provider = "github"

    def __init__(
        self,
        token: str,
        repo: str,
        *,
        api_url: str = "https://api.github.com",
        labels: tuple[str, ...] | list[str] = (),
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        super().__init__(timeout=timeout)
        self._token = token
        self._repo = repo.strip("/")
        self._api = api_url.rstrip("/")
        self._extra_labels = tuple(labels)
        self._secrets = (token,)

    def _headers(self) -> dict[str, str]:
        return {
            **super()._headers(),
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self._token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def _issues(self, suffix: str = "") -> str:
        return f"{self._api}/repos/{self._repo}/issues{suffix}"

    async def create_issue(self, finding_payload: dict, *, scan_url: str) -> TrackerIssue:
        rendered = render_issue(finding_payload, scan_url)
        body = {
            "title": rendered.title,
            "body": rendered.body,
            "labels": list((*rendered.labels, *self._extra_labels)),
        }
        data = await self._request("POST", self._issues(), json_body=body)
        number = (data or {}).get("number")
        if number is None:
            raise self._fail("issue created but no number in response", status=201)
        return TrackerIssue(url=str(data.get("html_url") or ""), key=str(number))

    async def issue_status(self, key: str) -> str:
        data = await self._request("GET", self._issues(f"/{key}"))
        return str((data or {}).get("state") or "")

    async def close_issue(self, key: str) -> None:
        await self._request(
            "PATCH", self._issues(f"/{key}"),
            json_body={"state": "closed", "state_reason": "completed"},
        )


# ================================================================== GitLab
class GitLabClient(_HttpTracker):
    """GitLab Issues. ``project_id`` is numeric or ``group/project``."""

    provider = "gitlab"

    def __init__(
        self,
        token: str,
        project_id: str | int,
        *,
        base_url: str = "https://gitlab.com",
        labels: tuple[str, ...] | list[str] = (),
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        super().__init__(timeout=timeout)
        self._token = token
        self._project = quote(str(project_id), safe="")
        self._base = base_url.rstrip("/")
        self._extra_labels = tuple(labels)
        self._secrets = (token,)

    def _headers(self) -> dict[str, str]:
        return {**super()._headers(), "PRIVATE-TOKEN": self._token}

    def _issues(self, suffix: str = "") -> str:
        return f"{self._base}/api/v4/projects/{self._project}/issues{suffix}"

    async def create_issue(self, finding_payload: dict, *, scan_url: str) -> TrackerIssue:
        rendered = render_issue(finding_payload, scan_url)
        body = {
            "title": rendered.title,
            "description": rendered.body,
            "labels": ",".join((*rendered.labels, *self._extra_labels)),
        }
        data = await self._request("POST", self._issues(), json_body=body)
        iid = (data or {}).get("iid")
        if iid is None:
            raise self._fail("issue created but no iid in response", status=201)
        return TrackerIssue(url=str(data.get("web_url") or ""), key=str(iid))

    async def issue_status(self, key: str) -> str:
        data = await self._request("GET", self._issues(f"/{key}"))
        return str((data or {}).get("state") or "")

    async def close_issue(self, key: str) -> None:
        await self._request("PUT", self._issues(f"/{key}"), json_body={"state_event": "close"})


# ================================================================== Linear
_LINEAR_PRIORITY = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 0}


class LinearClient(_HttpTracker):
    """Linear GraphQL API. Issue keys are Linear identifiers (``ENG-123``)."""

    provider = "linear"

    def __init__(
        self,
        api_key: str,
        team_id: str,
        *,
        endpoint: str = "https://api.linear.app/graphql",
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        super().__init__(timeout=timeout)
        self._key = api_key
        self._team = team_id
        self._endpoint = endpoint
        self._secrets = (api_key,)

    def _headers(self) -> dict[str, str]:
        return {**super()._headers(), "Authorization": self._key,
                "Content-Type": "application/json"}

    async def _gql(self, query: str, variables: dict) -> dict:
        data = await self._request(
            "POST", self._endpoint, json_body={"query": query, "variables": variables}, ok=(200,)
        )
        errors = (data or {}).get("errors")
        if errors:
            msg = "; ".join(str(e.get("message", e)) for e in errors)[:_MAX_SNIPPET]
            raise self._fail(f"GraphQL error: {msg}", status=200)
        return (data or {}).get("data") or {}

    async def create_issue(self, finding_payload: dict, *, scan_url: str) -> TrackerIssue:
        rendered = render_issue(finding_payload, scan_url)
        sev = str(finding_payload.get("severity") or "info").lower()
        query = (
            "mutation($input: IssueCreateInput!) { issueCreate(input: $input) "
            "{ success issue { id identifier url } } }"
        )
        variables = {
            "input": {
                "teamId": self._team,
                "title": rendered.title,
                "description": rendered.body,
                "priority": _LINEAR_PRIORITY.get(sev, 0),
            }
        }
        data = await self._gql(query, variables)
        result = data.get("issueCreate") or {}
        issue = result.get("issue") or {}
        if not result.get("success") or not issue.get("identifier"):
            raise self._fail("issueCreate did not return an issue", status=200)
        return TrackerIssue(url=str(issue.get("url") or ""), key=str(issue["identifier"]))

    async def issue_status(self, key: str) -> str:
        data = await self._gql(
            "query($id: String!) { issue(id: $id) { id state { name type } } }", {"id": key}
        )
        issue = data.get("issue") or {}
        return str((issue.get("state") or {}).get("name") or "")

    async def close_issue(self, key: str) -> None:
        data = await self._gql(
            "query($id: String!, $team: String!) { issue(id: $id) { id } "
            "team(id: $team) { states { nodes { id name type } } } }",
            {"id": key, "team": self._team},
        )
        issue_id = (data.get("issue") or {}).get("id")
        if not issue_id:
            raise self._fail(f"issue {key} not found", status=200)
        states = ((data.get("team") or {}).get("states") or {}).get("nodes") or []
        done = [s for s in states if s.get("type") == "completed"]
        if not done:
            raise self._fail("team has no 'completed' workflow state", status=200)
        chosen = next((s for s in done if (s.get("name") or "").lower() == "done"), done[0])
        result = await self._gql(
            "mutation($id: String!, $input: IssueUpdateInput!) "
            "{ issueUpdate(id: $id, input: $input) { success } }",
            {"id": issue_id, "input": {"stateId": chosen["id"]}},
        )
        if not (result.get("issueUpdate") or {}).get("success"):
            raise self._fail(f"issueUpdate for {key} reported failure", status=200)


# ================================================================== factory
PROVIDERS = ("jira", "github", "gitlab", "linear")


def tracker_from_config(config: dict) -> TrackerClient:
    """Instantiate a client from the JSON the API stores as ``integration_settings``.

    Shapes (``provider`` selects; unknown/missing keys raise ``ValueError``)::

        {"provider": "jira",   "base_url": "https://acme.atlassian.net",
         "email": "bot@acme.com", "api_token": "...", "project_key": "SEC",
         "issue_type": "Bug", "labels": []}
        {"provider": "github", "token": "ghp_...", "repo": "acme/app",
         "api_url": "https://api.github.com", "labels": []}
        {"provider": "gitlab", "token": "glpat-...", "project_id": "123" | "group/app",
         "base_url": "https://gitlab.com", "labels": []}
        {"provider": "linear", "api_key": "lin_api_...", "team_id": "<team uuid>"}

    ``labels`` (optional) are appended to the severity labels on every ticket.
    """
    provider = str(config.get("provider") or "").lower()
    try:
        if provider == "jira":
            return JiraClient(
                config["base_url"], config["email"], config["api_token"], config["project_key"],
                config.get("issue_type") or "Bug", labels=config.get("labels") or (),
            )
        if provider == "github":
            kwargs: dict[str, Any] = {"labels": config.get("labels") or ()}
            if config.get("api_url"):
                kwargs["api_url"] = config["api_url"]
            return GitHubClient(config["token"], config["repo"], **kwargs)
        if provider == "gitlab":
            kwargs = {"labels": config.get("labels") or ()}
            if config.get("base_url"):
                kwargs["base_url"] = config["base_url"]
            return GitLabClient(config["token"], config["project_id"], **kwargs)
        if provider == "linear":
            return LinearClient(config["api_key"], config["team_id"])
    except KeyError as exc:
        raise ValueError(f"{provider} tracker config missing {exc.args[0]!r}") from None
    raise ValueError(f"unknown tracker provider {provider!r}; expected one of {PROVIDERS}")


__all__ = [
    "PROVIDERS",
    "GitHubClient",
    "GitLabClient",
    "JiraClient",
    "LinearClient",
    "RenderedIssue",
    "TrackerClient",
    "TrackerError",
    "TrackerIssue",
    "cwe_url",
    "is_closed_status",
    "issue_title",
    "owasp_url",
    "render_issue",
    "severity_labels",
    "to_adf",
    "tracker_from_config",
]
