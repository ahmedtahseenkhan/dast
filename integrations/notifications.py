"""Event notifications — rules that route platform events to Slack, Teams, webhooks, email.

A :class:`NotificationRule` binds a set of events to one channel plus an optional
severity gate ("only ping me when there's a High+ finding") and workspace filter. A
:class:`Notifier` holds a list of rules and dispatches ``notify(event, payload)`` to
every rule that matches. Events:

  * ``scan.completed``  — payload ``{"scan": {...}, "findings": [Finding | dict]}``
  * ``scan.failed``     — payload ``{"scan": {...}, "error": "..."}``
  * ``finding.new_high``— payload ``{"scan": {...}, "finding": Finding | dict}``
  * ``finding.regressed``— payload ``{"scan": {...}, "finding": ..., "previous_status": ...}``
  * ``sla.breached``    — payload ``{"finding": ..., "due": datetime|str, "scan": {...}?}``

Any payload may carry ``scan_url`` (rendered as a link/button) and ``workspace_id``
(matched against the rule's). Findings may be ``detection.Finding`` objects or the
API's finding dicts — both are accepted everywhere.

Channels and their config dicts (stored by the API as JSON):

  * ``webhook``: ``{"url", "secret"?, "headers"?}`` — structured JSON body, headers
    ``X-NovaScan-Event``, ``X-NovaScan-Delivery`` and, when ``secret`` is set,
    ``X-NovaScan-Signature: sha256=<hmac of the raw body>``.
  * ``slack``:   ``{"url"}`` — incoming-webhook ``text`` + Block Kit ``blocks``.
  * ``teams``:   ``{"url"}`` — incoming-webhook / Workflows Adaptive Card message.
  * ``email``:   ``{"host", "port"?, "username"?, "password"?, "starttls"?, "ssl"?,
    "from_addr", "to": [..], "subject_prefix"?}`` — SMTP via ``smtplib`` in a thread.

These requests go to the operator's *own* endpoints, not to scan targets, so they
use a plain HTTP client rather than the target-scoped engine. Delivery is
best-effort: HTTP channels retry (bounded, exponential backoff) on 5xx and network
errors, never on 4xx; a failing or slow endpoint must never fail or delay a scan, so
errors are captured in the delivery report, not raised.

The pre-rule constructor (``Notifier(webhook_urls=…, slack_urls=…, min_severity=…)``)
and :meth:`Notifier.notify_scan_complete` are kept: they map onto one rule per URL.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import smtplib
import ssl
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from email.message import EmailMessage
from html import escape
from typing import Any

import httpx

from detection import Finding

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

EVENTS = frozenset(
    {"scan.completed", "scan.failed", "finding.new_high", "finding.regressed", "sla.breached"}
)
#: Events whose payload carries a severity the ``min_severity`` gate can apply to.
_SEVERITY_EVENTS = EVENTS - {"scan.failed"}
CHANNELS = ("webhook", "slack", "teams", "email")
_HTTP_CHANNELS = ("webhook", "slack", "teams")
_LEGACY_EVENTS = frozenset({"scan.completed", "scan.failed"})

SIGNATURE_HEADER = "X-NovaScan-Signature"
EVENT_HEADER = "X-NovaScan-Event"
DELIVERY_HEADER = "X-NovaScan-Delivery"

_EVENT_COLOR = {  # hex, for Teams cards / email accents
    "scan.completed": "2E7D32",
    "scan.failed": "C62828",
    "finding.new_high": "D84315",
    "finding.regressed": "AD1457",
    "sla.breached": "EF6C00",
}


# ============================================================ finding accessors
def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _sev(obj: Any) -> str:
    return str(_get(obj, "severity", "info") or "info").lower()


def severity_counts(findings: list[Finding] | list[dict]) -> dict[str, int]:
    counts = {s: 0 for s in _SEVERITY_ORDER}
    for f in findings:
        counts[_sev(f)] = counts.get(_sev(f), 0) + 1
    counts["total"] = len(findings)
    return counts


def _top_findings(findings: list[Any], limit: int = 5) -> list[Any]:
    return sorted(
        findings,
        key=lambda f: (-_SEVERITY_RANK.get(_sev(f), 0), -float(_get(f, "confidence", 0) or 0)),
    )[:limit]


_FINDING_FIELDS = (
    "check_id", "title", "severity", "confidence", "cwe", "owasp", "target_url", "param",
    "location", "method", "remediation", "fingerprint", "cvss_score", "cvss_vector",
    "evidence", "status",
)


def finding_to_dict(finding: Finding | dict) -> dict[str, Any]:
    """JSON-safe view of a finding (Finding object or API dict). No transaction."""
    out: dict[str, Any] = {}
    for name in _FINDING_FIELDS:
        value = _get(finding, name)
        if value is None and name not in ("param", "location"):
            continue
        out[name] = _jsonable(value)
    if "severity" in out:
        out["severity"] = str(out["severity"]).lower()
    return out


def _jsonable(value: Any) -> Any:
    return json.loads(json.dumps(value, default=_iso_default))


def _iso_default(value: Any) -> Any:
    isoformat = getattr(value, "isoformat", None)
    return isoformat() if callable(isoformat) else str(value)


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    return _iso_default(value)


def _scan_dict(scan: Mapping | None) -> dict[str, Any]:
    scan = scan or {}
    return {
        "id": scan.get("id"),
        "target": scan.get("target"),
        "seed_url": scan.get("seed_url"),
        "status": scan.get("status"),
        "workspace_id": scan.get("workspace_id"),
        "started_at": _iso(scan.get("started_at")),
        "finished_at": _iso(scan.get("finished_at")),
    }


def payload_max_severity(payload: Mapping) -> str | None:
    """Highest severity the payload speaks of, or None when it carries none."""
    if payload.get("finding") is not None:
        return _sev(payload["finding"])
    findings = payload.get("findings")
    if findings:
        return max((_sev(f) for f in findings), key=lambda s: _SEVERITY_RANK.get(s, 0))
    summary = payload.get("summary")
    if isinstance(summary, Mapping):
        for s in _SEVERITY_ORDER:
            if summary.get(s):
                return s
    return None


# ============================================================ payload builders
def _completeness(scan: Mapping):  # type: ignore[no-untyped-def]
    """Whether the scan finished, read with the same rule as every report: a stopped
    scan with no findings is announced as incomplete, never as clean."""
    from reports.completeness import scan_completeness

    return scan_completeness(scan.get("status"), scan.get("result"))


def _breakdown(counts: Mapping, done) -> str:  # type: ignore[no-untyped-def]
    parts = [f"{counts[s]} {s}" for s in _SEVERITY_ORDER if counts.get(s)]
    if parts:
        return ", ".join(parts)
    return "no findings" if done.complete else "no findings in what it reached"


def build_webhook_payload(scan: dict, findings: list[Finding] | list[dict]) -> dict[str, Any]:
    return {
        "event": "scan.completed",
        "scan": {
            "id": scan.get("id"),
            "target": scan.get("target"),
            "seed_url": scan.get("seed_url"),
            "status": scan.get("status"),
            "completeness": _completeness(scan).to_dict(),
            "finished_at": _iso(scan.get("finished_at")),
        },
        "summary": severity_counts(findings),
        "top_findings": [
            {
                "title": _get(f, "title"),
                "severity": _sev(f),
                "cwe": _get(f, "cwe"),
                "target_url": _get(f, "target_url"),
            }
            for f in _top_findings(findings)
        ],
    }


def build_slack_payload(scan: dict, findings: list[Finding] | list[dict]) -> dict[str, Any]:
    counts = severity_counts(findings)
    target = scan.get("target") or scan.get("seed_url") or "target"
    done = _completeness(scan)
    breakdown = _breakdown(counts, done)
    top = _top_findings(findings, limit=3)
    top_txt = "".join(f"\n• {_get(f, 'title')} ({_sev(f)})" for f in top)
    status = scan.get("status", "completed")
    caveat = "" if done.complete else f" {done.reason}"
    text = (
        f":shield: DAST scan of *{target}* {status} — {breakdown} "
        f"({counts['total']} total).{caveat}{top_txt}"
    )
    return {"text": text}


def build_event_payload(event: str, payload: Mapping) -> dict[str, Any]:
    """Structured JSON body for the generic webhook channel."""
    if event == "scan.completed":
        body = build_webhook_payload(payload.get("scan") or {}, list(payload.get("findings") or []))
        if payload.get("workspace_id") is not None:
            body["workspace_id"] = payload["workspace_id"]
        if payload.get("scan_url"):
            body["scan_url"] = payload["scan_url"]
        return body
    body: dict[str, Any] = {"event": event}
    for key, value in payload.items():
        if key == "scan":
            body["scan"] = _scan_dict(value)
        elif key == "finding":
            body["finding"] = finding_to_dict(value)
        elif key == "findings":
            body["summary"] = severity_counts(list(value or []))
        else:
            body[key] = _jsonable(value)
    return body


@dataclass(frozen=True)
class EventSummary:
    """Channel-neutral rendering of an event, from which each card format is built."""

    title: str
    text: str
    facts: tuple[tuple[str, str], ...]
    color: str
    scan_url: str | None


def summarise_event(event: str, payload: Mapping) -> EventSummary:
    scan = payload.get("scan") or {}
    target = scan.get("target") or scan.get("seed_url") or "target"
    scan_url = payload.get("scan_url") or None
    color = _EVENT_COLOR.get(event, "546E7A")
    finding = payload.get("finding")
    facts: list[tuple[str, str]] = []

    if event == "scan.completed":
        findings = list(payload.get("findings") or [])
        counts = severity_counts(findings)
        done = _completeness(scan)
        breakdown = _breakdown(counts, done)
        facts = [("Target", str(target)), ("Findings", f"{breakdown} ({counts['total']} total)")]
        if not done.complete:
            facts.append(("Coverage", done.reason))
        for f in _top_findings(findings, limit=3):
            facts.append((_sev(f).capitalize(), str(_get(f, "title"))))
        title = (f"Scan of {target} completed" if done.complete
                 else f"Scan of {target} ended before completing")
        return EventSummary(
            title, f"{breakdown} ({counts['total']} total)", tuple(facts), color, scan_url,
        )
    if event == "scan.failed":
        error = str(payload.get("error") or "unknown error")
        return EventSummary(
            f"Scan of {target} failed", error, (("Target", str(target)), ("Error", error)),
            color, scan_url,
        )

    title = str(_get(finding, "title") or "Finding")
    sev = _sev(finding)
    url = str(_get(finding, "target_url") or "")
    param = _get(finding, "param")
    facts = [("Severity", sev), ("URL", url)]
    if param:
        facts.append(("Parameter", str(param)))
    if _get(finding, "cvss_score"):
        facts.append(("CVSS", f"{float(_get(finding, 'cvss_score')):.1f}"))
    if _get(finding, "cwe"):
        facts.append(("CWE", str(_get(finding, "cwe"))))
    if event == "finding.new_high":
        return EventSummary(
            f"New {sev} finding on {target}", f"{title} at {url}", tuple(facts), color, scan_url
        )
    if event == "finding.regressed":
        prev = payload.get("previous_status")
        if prev:
            facts.append(("Previously", str(prev)))
        return EventSummary(
            f"Regression on {target}: {title}",
            f"{title} ({sev}) has reappeared at {url}", tuple(facts), color, scan_url,
        )
    due = _iso(payload.get("due"))
    if due:
        facts.append(("Due", due))
    return EventSummary(
        f"SLA breached: {title}", f"{title} ({sev}) at {url} is past its remediation deadline",
        tuple(facts), color, scan_url,
    )


_SLACK_EMOJI = {
    "scan.completed": ":shield:",
    "scan.failed": ":x:",
    "finding.new_high": ":rotating_light:",
    "finding.regressed": ":leftwards_arrow_with_hook:",
    "sla.breached": ":alarm_clock:",
}


def build_slack_message(event: str, payload: Mapping) -> dict[str, Any]:
    """Incoming-webhook message: ``text`` fallback plus Block Kit ``blocks``."""
    if event == "scan.completed":
        text = build_slack_payload(payload.get("scan") or {}, list(payload.get("findings") or []))
        text = text["text"]
    else:
        s = summarise_event(event, payload)
        text = f"{_SLACK_EMOJI.get(event, '')} *{s.title}* — {s.text}".strip()
    summary = summarise_event(event, payload)
    blocks: list[dict[str, Any]] = [
        {"type": "section", "text": {"type": "mrkdwn", "text": text}},
    ]
    if summary.facts:
        fields = [
            {"type": "mrkdwn", "text": f"*{k}:* {v}"} for k, v in summary.facts[:10]
        ]
        blocks.append({"type": "section", "fields": fields})
    if summary.scan_url:
        blocks.append(
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Open in NovaScan"},
                        "url": summary.scan_url,
                    }
                ],
            }
        )
    return {"text": text, "blocks": blocks}


def build_teams_message(event: str, payload: Mapping) -> dict[str, Any]:
    """Adaptive Card wrapped for a Teams incoming webhook / Workflows trigger."""
    s = summarise_event(event, payload)
    body: list[dict[str, Any]] = [
        {"type": "TextBlock", "size": "Large", "weight": "Bolder", "text": s.title, "wrap": True},
        {"type": "TextBlock", "text": s.text, "wrap": True, "isSubtle": True},
    ]
    if s.facts:
        body.append(
            {"type": "FactSet", "facts": [{"title": k, "value": v} for k, v in s.facts]}
        )
    card: dict[str, Any] = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "msteams": {"width": "Full"},
        "body": body,
    }
    if s.scan_url:
        card["actions"] = [
            {"type": "Action.OpenUrl", "title": "Open in NovaScan", "url": s.scan_url}
        ]
    return {
        "type": "message",
        "summary": s.title,
        "themeColor": s.color,
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": card,
            }
        ],
    }


def build_email_message(event: str, payload: Mapping, config: Mapping) -> EmailMessage:
    s = summarise_event(event, payload)
    prefix = str(config.get("subject_prefix") or "[NovaScan]").strip()
    msg = EmailMessage()
    msg["Subject"] = f"{prefix} {s.title}"
    msg["From"] = str(config["from_addr"])
    to = config.get("to") or []
    msg["To"] = ", ".join(to) if isinstance(to, (list, tuple)) else str(to)
    msg["X-NovaScan-Event"] = event
    lines = [s.title, "", s.text, ""]
    lines += [f"{k}: {v}" for k, v in s.facts]
    if s.scan_url:
        lines += ["", f"Open in NovaScan: {s.scan_url}"]
    msg.set_content("\n".join(lines))
    facts_html = "".join(
        f"<tr><th align='left'>{escape(k)}</th><td>{escape(v)}</td></tr>" for k, v in s.facts
    )
    link = (
        f"<p><a href='{escape(s.scan_url, quote=True)}'>Open in NovaScan</a></p>"
        if s.scan_url else ""
    )
    msg.add_alternative(
        f"<html><body style='font-family:sans-serif'>"
        f"<h2 style='border-left:6px solid #{s.color};padding-left:8px'>{escape(s.title)}</h2>"
        f"<p>{escape(s.text)}</p><table>{facts_html}</table>{link}</body></html>",
        subtype="html",
    )
    return msg


# ============================================================ signing
def sign_payload(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def verify_signature(secret: str, body: bytes, header_value: str) -> bool:
    """For webhook consumers (and tests): constant-time check of the signature header."""
    return hmac.compare_digest(sign_payload(secret, body), header_value or "")


# ============================================================ rules
@dataclass
class NotificationRule:
    """One routing rule: which events, to which channel, gated how.

    ``config`` is the channel's config dict (see module docstring). ``events`` is a
    subset of :data:`EVENTS`. ``min_severity`` (e.g. ``"high"``) suppresses
    severity-bearing events below it; ``scan.failed`` is never gated. A rule with a
    ``workspace_id`` only fires for payloads whose ``workspace_id`` (top-level or in
    ``scan``) equals it.
    """

    channel: str
    config: dict[str, Any] = field(default_factory=dict)
    events: frozenset[str] = frozenset({"scan.completed"})
    min_severity: str | None = None
    workspace_id: str | None = None
    name: str = ""
    enabled: bool = True

    def __post_init__(self) -> None:
        self.channel = str(self.channel).lower()
        if self.channel not in CHANNELS:
            raise ValueError(f"unknown channel {self.channel!r}; expected one of {CHANNELS}")
        self.events = frozenset(str(e) for e in self.events)
        unknown = self.events - EVENTS
        if unknown:
            raise ValueError(
                f"unknown events {sorted(unknown)}; expected subset of {sorted(EVENTS)}"
            )
        if self.min_severity is not None:
            self.min_severity = str(self.min_severity).lower()
            if self.min_severity not in _SEVERITY_RANK:
                raise ValueError(f"unknown severity {self.min_severity!r}")
        if self.channel in _HTTP_CHANNELS and not self.config.get("url"):
            raise ValueError(f"{self.channel} rule needs config['url']")
        if self.channel == "email":
            missing = [k for k in ("host", "from_addr", "to") if not self.config.get(k)]
            if missing:
                raise ValueError(f"email rule needs config {missing}")

    @property
    def min_rank(self) -> int | None:
        return _SEVERITY_RANK[self.min_severity] if self.min_severity else None

    def matches(self, event: str, payload: Mapping) -> bool:
        if not self.enabled or event not in self.events:
            return False
        if self.workspace_id is not None:
            ws = payload.get("workspace_id")
            if ws is None:
                ws = (payload.get("scan") or {}).get("workspace_id")
            if ws != self.workspace_id:
                return False
        if self.min_rank is not None and event in _SEVERITY_EVENTS:
            sev = payload_max_severity(payload)
            if sev is None or _SEVERITY_RANK.get(sev, 0) < self.min_rank:
                return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel": self.channel,
            "config": dict(self.config),
            "events": sorted(self.events),
            "min_severity": self.min_severity,
            "workspace_id": self.workspace_id,
            "name": self.name,
            "enabled": self.enabled,
        }

    @classmethod
    def from_dict(cls, data: Mapping) -> NotificationRule:
        return cls(
            channel=data["channel"],
            config=dict(data.get("config") or {}),
            events=frozenset(data.get("events") or {"scan.completed"}),
            min_severity=data.get("min_severity"),
            workspace_id=data.get("workspace_id"),
            name=str(data.get("name") or ""),
            enabled=bool(data.get("enabled", True)),
        )


# ============================================================ SMTP
def send_via_smtp(config: Mapping, message: EmailMessage) -> None:
    """Blocking SMTP delivery. STARTTLS by default; ``ssl: true`` for implicit TLS."""
    host = str(config["host"])
    port = int(config.get("port") or (465 if config.get("ssl") else 587))
    timeout = float(config.get("timeout") or 10.0)
    context = ssl.create_default_context()
    if config.get("ssl"):
        server: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=timeout, context=context)
    else:
        server = smtplib.SMTP(host, port, timeout=timeout)
    with server:
        server.ehlo()
        if not config.get("ssl") and config.get("starttls", True):
            server.starttls(context=context)
            server.ehlo()
        if config.get("username"):
            server.login(str(config["username"]), str(config.get("password") or ""))
        server.send_message(message)


Mailer = Callable[[Mapping, EmailMessage], None]
Sleeper = Callable[[float], Awaitable[None]]


# ============================================================ notifier
class Notifier:
    """Dispatches events to every matching :class:`NotificationRule`. Never raises."""

    def __init__(
        self,
        rules: list[NotificationRule] | None = None,
        *,
        webhook_urls: list[str] | None = None,
        slack_urls: list[str] | None = None,
        teams_urls: list[str] | None = None,
        min_severity: str | None = None,
        webhook_secret: str | None = None,
        timeout: float = 8.0,
        max_attempts: int = 3,
        backoff: float = 0.5,
        sleep: Sleeper | None = None,
        mailer: Mailer | None = None,
    ) -> None:
        self.rules: list[NotificationRule] = list(rules or [])
        # Legacy / env construction: one rule per URL, completed + failed events.
        for url in webhook_urls or []:
            if url:
                cfg: dict[str, Any] = {"url": url}
                if webhook_secret:
                    cfg["secret"] = webhook_secret
                self.rules.append(self._legacy_rule("webhook", cfg, min_severity))
        for url in slack_urls or []:
            if url:
                self.rules.append(self._legacy_rule("slack", {"url": url}, min_severity))
        for url in teams_urls or []:
            if url:
                self.rules.append(self._legacy_rule("teams", {"url": url}, min_severity))
        self._timeout = timeout
        self._max_attempts = max(1, int(max_attempts))
        self._backoff = backoff
        self._sleep = sleep
        self._mailer = mailer

    @staticmethod
    def _legacy_rule(channel: str, cfg: dict, min_severity: str | None) -> NotificationRule:
        return NotificationRule(
            channel=channel, config=cfg, events=_LEGACY_EVENTS,
            min_severity=(min_severity or None), name=f"env:{channel}",
        )

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None, **kwargs: Any) -> Notifier:
        """Build from ``DAST_NOTIFY_WEBHOOK`` / ``_SLACK`` / ``_TEAMS`` (comma-separated
        URLs), ``DAST_NOTIFY_WEBHOOK_SECRET``, ``DAST_NOTIFY_MIN_SEVERITY`` and, optionally,
        ``DAST_NOTIFY_EVENTS`` (comma-separated; default ``scan.completed,scan.failed``)."""
        env = environ if environ is not None else os.environ

        def _urls(name: str) -> list[str]:
            return [u.strip() for u in env.get(name, "").split(",") if u.strip()]

        notifier = cls(
            webhook_urls=_urls("DAST_NOTIFY_WEBHOOK"),
            slack_urls=_urls("DAST_NOTIFY_SLACK"),
            teams_urls=_urls("DAST_NOTIFY_TEAMS"),
            min_severity=env.get("DAST_NOTIFY_MIN_SEVERITY") or None,
            webhook_secret=env.get("DAST_NOTIFY_WEBHOOK_SECRET") or None,
            **kwargs,
        )
        events = _urls("DAST_NOTIFY_EVENTS")
        if events:
            for rule in notifier.rules:
                rule.events = frozenset(events) & EVENTS
        return notifier

    # ---------------------------------------------------------------- introspection
    @property
    def enabled(self) -> bool:
        return any(r.enabled for r in self.rules)

    @property
    def _webhooks(self) -> list[str]:
        return [r.config["url"] for r in self.rules if r.channel == "webhook"]

    @property
    def _slacks(self) -> list[str]:
        return [r.config["url"] for r in self.rules if r.channel == "slack"]

    def matching_rules(self, event: str, payload: Mapping) -> list[NotificationRule]:
        return [r for r in self.rules if r.matches(event, payload)]

    # ---------------------------------------------------------------- dispatch
    async def notify_scan_complete(
        self, scan: dict, findings: list[Finding] | list[dict]
    ) -> dict[str, Any]:
        """Legacy entry point: ``notify("scan.completed", {"scan": …, "findings": …})``."""
        payload: dict[str, Any] = {"scan": scan, "findings": findings}
        if scan.get("workspace_id") is not None:
            payload["workspace_id"] = scan["workspace_id"]
        if scan.get("scan_url"):
            payload["scan_url"] = scan["scan_url"]
        return await self.notify("scan.completed", payload)

    async def notify(self, event: str, payload: Mapping) -> dict[str, Any]:
        """Deliver ``event`` to every matching rule. Returns ``{sent, skipped, errors}``.

        Raises ``ValueError`` only for an unknown event name (a programming error);
        delivery failures are reported, never raised.
        """
        if event not in EVENTS:
            raise ValueError(f"unknown event {event!r}; expected one of {sorted(EVENTS)}")
        rules = self.matching_rules(event, payload)
        if not rules:
            return {"sent": 0, "skipped": True, "errors": []}
        sent = 0
        errors: list[str] = []
        http_rules = [r for r in rules if r.channel in _HTTP_CHANNELS]
        email_rules = [r for r in rules if r.channel == "email"]
        if http_rules:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                for rule in http_rules:
                    ok, err = await self._deliver_http(client, rule, event, payload)
                    sent += ok
                    if err:
                        errors.append(f"{rule.name or rule.channel} {rule.config['url']}: {err}")
        for rule in email_rules:
            ok, err = await self._deliver_email(rule, event, payload)
            sent += ok
            if err:
                errors.append(f"{rule.name or 'email'} {rule.config.get('host')}: {err}")
        return {"sent": sent, "skipped": False, "errors": errors}

    async def _deliver_http(
        self, client: httpx.AsyncClient, rule: NotificationRule, event: str, payload: Mapping
    ) -> tuple[int, str | None]:
        try:
            if rule.channel == "webhook":
                body = build_event_payload(event, payload)
            elif rule.channel == "slack":
                body = build_slack_message(event, payload)
            else:
                body = build_teams_message(event, payload)
            raw = json.dumps(body, separators=(",", ":"), sort_keys=True, default=_iso_default)
            content = raw.encode("utf-8")
            headers = {
                "Content-Type": "application/json",
                "User-Agent": "NovaScan-Notifier",
                EVENT_HEADER: event,
                DELIVERY_HEADER: uuid.uuid4().hex,
            }
            if rule.channel == "webhook":
                extra = rule.config.get("headers") or {}
                headers.update({str(k): str(v) for k, v in extra.items()})
                secret = rule.config.get("secret")
                if secret:
                    headers[SIGNATURE_HEADER] = sign_payload(str(secret), content)
        except Exception as exc:  # noqa: BLE001 — a bad payload must not raise out of notify()
            return 0, f"render failed: {type(exc).__name__}: {exc}"
        return await self._post_with_retry(client, rule.config["url"], content, headers)

    async def _post_with_retry(
        self, client: httpx.AsyncClient, url: str, content: bytes, headers: dict[str, str]
    ) -> tuple[int, str | None]:
        """POST; retry on 5xx / transport errors with exponential backoff. 4xx is final."""
        last = "no attempts"
        for attempt in range(self._max_attempts):
            try:
                resp = await client.post(url, content=content, headers=headers)
            except Exception as exc:  # noqa: BLE001 — delivery is best-effort
                last = f"{type(exc).__name__}: {exc}"
            else:
                if resp.status_code < 400:
                    return 1, None
                last = f"HTTP {resp.status_code}"
                if resp.status_code < 500:
                    return 0, last
            if attempt + 1 < self._max_attempts:
                await (self._sleep or asyncio.sleep)(self._backoff * (2 ** attempt))
        return 0, f"{last} after {self._max_attempts} attempt(s)"

    async def _deliver_email(
        self, rule: NotificationRule, event: str, payload: Mapping
    ) -> tuple[int, str | None]:
        try:
            message = build_email_message(event, payload, rule.config)
            mailer = self._mailer or send_via_smtp
            await asyncio.to_thread(mailer, rule.config, message)
            return 1, None
        except Exception as exc:  # noqa: BLE001 — delivery is best-effort
            return 0, f"{type(exc).__name__}: {exc}"


__all__ = [
    "CHANNELS",
    "DELIVERY_HEADER",
    "EVENTS",
    "EVENT_HEADER",
    "SIGNATURE_HEADER",
    "EventSummary",
    "NotificationRule",
    "Notifier",
    "build_email_message",
    "build_event_payload",
    "build_slack_message",
    "build_slack_payload",
    "build_teams_message",
    "build_webhook_payload",
    "finding_to_dict",
    "payload_max_severity",
    "send_via_smtp",
    "severity_counts",
    "sign_payload",
    "summarise_event",
    "verify_signature",
]
