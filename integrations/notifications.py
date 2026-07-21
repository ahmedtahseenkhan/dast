"""Scan-completion notifications to generic webhooks and Slack.

On scan completion the platform can POST a summary to one or more webhooks. Two
shapes are produced:

  * **generic webhook** — a structured JSON body (event, scan, summary, top findings)
    for downstream automation / SIEM ingestion,
  * **Slack** — a ``{"text": …}`` message for an incoming-webhook channel.

These requests go to the operator's *own* endpoints (configured out-of-band), not to
scan targets, so they use a plain HTTP client rather than the target-scoped engine.
Delivery is best-effort: a failing or slow webhook must never fail or delay a scan —
errors are captured and returned, not raised.

An optional minimum-severity gate suppresses noise ("only ping me when there's a High+
finding").
"""

from __future__ import annotations

from typing import Any

import httpx

from detection import Finding

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s: 0 for s in _SEVERITY_ORDER}
    for f in findings:
        counts[str(f.severity)] = counts.get(str(f.severity), 0) + 1
    counts["total"] = len(findings)
    return counts


def _top_findings(findings: list[Finding], limit: int = 5) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (-_SEVERITY_RANK.get(str(f.severity), 0), -f.confidence),
    )[:limit]


def build_webhook_payload(scan: dict, findings: list[Finding]) -> dict[str, Any]:
    return {
        "event": "scan.completed",
        "scan": {
            "id": scan.get("id"),
            "target": scan.get("target"),
            "seed_url": scan.get("seed_url"),
            "status": scan.get("status"),
            "finished_at": _iso(scan.get("finished_at")),
        },
        "summary": severity_counts(findings),
        "top_findings": [
            {
                "title": f.title,
                "severity": str(f.severity),
                "cwe": f.cwe,
                "target_url": f.target_url,
            }
            for f in _top_findings(findings)
        ],
    }


def build_slack_payload(scan: dict, findings: list[Finding]) -> dict[str, Any]:
    counts = severity_counts(findings)
    target = scan.get("target") or scan.get("seed_url") or "target"
    parts = [f"{counts[s]} {s}" for s in _SEVERITY_ORDER if counts.get(s)]
    breakdown = ", ".join(parts) if parts else "no findings"
    top = _top_findings(findings, limit=3)
    top_txt = "".join(f"\n• {f.title} ({f.severity})" for f in top)
    status = scan.get("status", "completed")
    text = (
        f":shield: DAST scan of *{target}* {status} — {breakdown} "
        f"({counts['total']} total).{top_txt}"
    )
    return {"text": text}


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    isoformat = getattr(value, "isoformat", None)
    return isoformat() if callable(isoformat) else str(value)


class Notifier:
    """Delivers scan-completion notifications to configured webhooks."""

    def __init__(
        self,
        webhook_urls: list[str] | None = None,
        slack_urls: list[str] | None = None,
        *,
        min_severity: str | None = None,
        timeout: float = 8.0,
    ) -> None:
        self._webhooks = [u for u in (webhook_urls or []) if u]
        self._slacks = [u for u in (slack_urls or []) if u]
        self._min_rank = _SEVERITY_RANK.get((min_severity or "").lower()) if min_severity else None
        self._timeout = timeout

    @property
    def enabled(self) -> bool:
        return bool(self._webhooks or self._slacks)

    def _passes_gate(self, findings: list[Finding]) -> bool:
        if self._min_rank is None:
            return True
        return any(_SEVERITY_RANK.get(str(f.severity), 0) >= self._min_rank for f in findings)

    async def notify_scan_complete(self, scan: dict, findings: list[Finding]) -> dict[str, Any]:
        """POST to every configured webhook. Returns a delivery report; never raises."""
        if not self.enabled or not self._passes_gate(findings):
            return {"sent": 0, "skipped": True, "errors": []}
        webhook_body = build_webhook_payload(scan, findings)
        slack_body = build_slack_payload(scan, findings)
        sent = 0
        errors: list[str] = []
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            for url in self._webhooks:
                ok, err = await self._post(client, url, webhook_body)
                sent += ok
                if err:
                    errors.append(f"{url}: {err}")
            for url in self._slacks:
                ok, err = await self._post(client, url, slack_body)
                sent += ok
                if err:
                    errors.append(f"{url}: {err}")
        return {"sent": sent, "skipped": False, "errors": errors}

    async def _post(
        self, client: httpx.AsyncClient, url: str, body: dict
    ) -> tuple[int, str | None]:
        try:
            resp = await client.post(url, json=body)
            if resp.status_code >= 400:
                return 0, f"HTTP {resp.status_code}"
            return 1, None
        except Exception as exc:  # noqa: BLE001 — delivery is best-effort
            return 0, f"{type(exc).__name__}: {exc}"
