"""``dast-scan record-session`` — log in by hand once, save the session for scans.

Some logins no script should complete: a one-time code, SSO through an identity
provider, a CAPTCHA. This opens a real browser window on your machine at the site,
you log in as you normally would, and when the app is showing you press Enter in the
terminal. Everything the browser holds for the site — cookies (including the
HttpOnly ones a page cannot read), localStorage, sessionStorage and the page you
ended on — is written to a session file.

Give that file to a scan: upload it under "Browser session" in New scan, or pass it
to ``dast-scan --browser-session FILE``. It is a live credential: keep it like a
password, and record a fresh one when the session expires.

Exit codes: 0 written; 2 usage error or no browser available.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dast-scan record-session",
        description="Open a browser, log in by hand, save the session for scans.",
    )
    p.add_argument("url", help="The site's login page (or any page that leads to it).")
    p.add_argument("-o", "--output", default="session.json",
                   help="Where to write the session file (default: session.json).")
    return p


def record_session_main(argv: list[str]) -> int:
    opts = build_parser().parse_args(argv)
    if not opts.url.startswith(("http://", "https://")):
        print("error: the URL must start with http:// or https://", file=sys.stderr)
        return 2
    try:
        from scanner.crawler.browser_login import record_session
    except ImportError:  # pragma: no cover - depends on the optional install
        print("error: needs Playwright — pip install '.[browser]' && playwright install chromium",
              file=sys.stderr)
        return 2
    try:
        session = asyncio.run(record_session(opts.url))
    except Exception as exc:  # noqa: BLE001 — no display, no browser installed, window closed
        print(f"error: could not record the session: {exc}", file=sys.stderr)
        return 2
    out = Path(opts.output)
    out.write_text(session.to_json(), encoding="utf-8")
    try:
        os.chmod(out, 0o600)  # a live credential: readable by its owner only
    except OSError:
        pass
    stored = sum(len(kv) for kv in session.local_storage.values())
    print(f"Saved {len(session.cookies)} cookie(s) and {stored} storage item(s) to {out}.")
    print("Treat it like a password. Use it in New scan → Browser session, or with "
          f"--browser-session {out}.")
    return 0
