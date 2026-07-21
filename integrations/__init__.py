"""Outbound integrations — notifications (webhook / Slack) and, later, trackers/SIEM."""

from __future__ import annotations

from .notifications import (
    Notifier,
    build_slack_payload,
    build_webhook_payload,
    severity_counts,
)

__all__ = [
    "Notifier",
    "build_slack_payload",
    "build_webhook_payload",
    "severity_counts",
]
