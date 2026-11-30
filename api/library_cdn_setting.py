"""Whether the scan's browser may load a page's libraries from public CDNs.

The rule itself, and why, is scanner.crawler.library_cdns. This is the admin switch:
a stored setting wins over the deployment's ``DAST_BROWSER_LIBRARY_CDNS``, which wins
over the default (on).
"""

from __future__ import annotations

import os
from typing import Any

from scanner.crawler.library_cdns import ENV, LIBRARY_CDN_HOSTS

SETTING_KEY = "browser_library_cdns"


def _env_enabled() -> bool | None:
    raw = os.environ.get(ENV, "").strip().lower()
    if raw in {"0", "false", "no", "off"}:
        return False
    if raw in {"1", "true", "yes", "on"}:
        return True
    return None


def effective(st: Any) -> dict[str, Any]:
    """``{"enabled", "source", "hosts"}`` for the settings page and for a scan."""
    try:
        row = st.repo.get_setting(SETTING_KEY)
    except Exception:  # noqa: BLE001 — no settings table: env or default
        row = None
    stored = (row or {}).get("value") or {}
    hosts = sorted(LIBRARY_CDN_HOSTS)
    if isinstance(stored.get("enabled"), bool):
        return {"enabled": stored["enabled"], "source": "settings", "hosts": hosts}
    env = _env_enabled()
    if env is not None:
        return {"enabled": env, "source": "env", "hosts": hosts}
    return {"enabled": True, "source": "default", "hosts": hosts}
