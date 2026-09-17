"""Outbound integrations — notifications, issue trackers, SLA policy."""

from __future__ import annotations

from .notifications import (
    EVENTS,
    NotificationRule,
    Notifier,
    build_event_payload,
    build_slack_message,
    build_slack_payload,
    build_teams_message,
    build_webhook_payload,
    finding_to_dict,
    severity_counts,
    sign_payload,
    verify_signature,
)
from .sla import DEFAULT_SLA, days_remaining, due_date, is_breached
from .trackers import (
    GitHubClient,
    GitLabClient,
    JiraClient,
    LinearClient,
    TrackerClient,
    TrackerError,
    TrackerIssue,
    is_closed_status,
    render_issue,
    tracker_from_config,
)

__all__ = [
    "DEFAULT_SLA",
    "EVENTS",
    "GitHubClient",
    "GitLabClient",
    "JiraClient",
    "LinearClient",
    "NotificationRule",
    "Notifier",
    "TrackerClient",
    "TrackerError",
    "TrackerIssue",
    "build_event_payload",
    "build_slack_message",
    "build_slack_payload",
    "build_teams_message",
    "build_webhook_payload",
    "days_remaining",
    "due_date",
    "finding_to_dict",
    "is_breached",
    "is_closed_status",
    "render_issue",
    "severity_counts",
    "sign_payload",
    "tracker_from_config",
    "verify_signature",
]
