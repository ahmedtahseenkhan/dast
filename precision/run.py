"""Scan every clean application and fail on any false finding.

    python -m precision                 # build, start, scan all apps, write RESULTS.md
    python -m precision --app laravel   # one app
    python -m precision --no-start      # the apps are already running

Each app (precision/apps/) is a correctly built application on its framework's own
defaults: sign-in and sign-out, two users who each own their records, list pages with
search and date filters, detail and edit forms, a JSON API. Nothing in them is
vulnerable on purpose, so the gate is simple: **no finding at Medium or above**. Lows
and notes are listed for review — a clean app on default settings has real hardening
gaps (no HSTS over http, a version banner) — and a Low that a review shows false is
fixed the same way.

Before precision, coverage: a scan that did not sign in, lost its session, or reached
too little of the app proves nothing, and fails the suite rather than passing as
clean. (The first scan of the FastAPI app crawled one page — its "/" redirects — and
reported a complete, clean scan.)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
COMPOSE = ROOT / "docker-compose.yml"
OUT = ROOT / "out"
GATED = ("critical", "high", "medium")


@dataclass(frozen=True)
class App:
    name: str
    framework: str
    port: int
    login_path: str
    verify_path: str
    username: str
    second_username: str
    username_field: str
    csrf_field: str | None
    #: Coverage the scan must reach for its result to mean anything.
    min_pages: int = 6
    min_inputs: int = 15
    #: Next.js names itself "localhost" in its redirects; the scan's scope must match.
    host: str = "127.0.0.1"
    password_field: str = "password"
    #: Compose services the app needs (default: the one named after it), and a
    #: one-shot service run after they start (WordPress's WP-CLI install).
    services: tuple[str, ...] = ()
    setup: str | None = None
    #: Findings a stock install of this app genuinely has at Medium or above, by check
    #: id, with the reason. Listed in the results, never failed on; anything else at
    #: Medium or above is still a false positive.
    known_true: dict[str, str] = field(default_factory=dict)

    @property
    def base(self) -> str:
        return f"http://{self.host}:{self.port}"


PASSWORD, SECOND_PASSWORD = "Precision-Pass-1", "Precision-Pass-2"

APPS = (
    App("fastapi", "FastAPI 0.115 (Starlette sessions, Jinja2)", 27320, "/login", "/orders",
        "alice@example.com", "bob@example.com", "email", "csrf_token"),
    App("django", "Django 5.1 (contrib.auth, CSRF middleware)", 27321, "/accounts/login/",
        "/orders/", "alice", "bob", "username", "csrfmiddlewaretoken"),
    App("laravel", "Laravel 13 + Breeze (Blade)", 27322, "/login", "/dashboard",
        "alice@example.com", "bob@example.com", "email", "_token"),
    App("nextjs", "Next.js 15 App Router + Auth.js v5", 27323, "/login", "/orders",
        "alice@example.com", "bob@example.com", "email", None, host="localhost"),
    App("express", "Express 4 (express-session, helmet, EJS)", 27324, "/login", "/orders",
        "alice@example.com", "bob@example.com", "email", "_csrf"),
    App("rails", "Rails 8 (the built-in authentication generator)", 27325, "/session/new",
        "/orders", "alice@example.com", "bob@example.com", "email_address",
        "authenticity_token"),
    App("wordpress", "WordPress 7.1 (official image, stock install)", 27326, "/wp-login.php",
        "/wp-admin/profile.php", "alice", "bob", "log", None, password_field="pwd",
        services=("wordpress-db", "wordpress"), setup="wordpress-setup", min_inputs=8),
)


def _up(apps: list[App]) -> None:
    services = [svc for a in apps for svc in (a.services or (a.name,))]
    subprocess.run(["docker", "compose", "-f", str(COMPOSE), "up", "-d", "--build",
                    *services], check=True)
    for app in apps:
        if app.setup:
            subprocess.run(["docker", "compose", "-f", str(COMPOSE), "--profile", "setup",
                            "run", "--rm", app.setup], check=True)
    deadline = time.monotonic() + 180
    for app in apps:
        while True:
            try:
                urllib.request.urlopen(app.base + app.login_path, timeout=5)
                break
            except urllib.error.HTTPError:
                break  # answering at all is enough
            except OSError:
                if time.monotonic() > deadline:
                    raise SystemExit(f"{app.name} did not start on {app.base}") from None
                time.sleep(2)


def _scan(app: App) -> dict:
    OUT.mkdir(exist_ok=True)
    report = OUT / f"{app.name}.json"
    cmd = [sys.executable, "-c", "from cli.main import main; raise SystemExit(main())",
           app.base + "/", "--authorized-by", "precision-suite", "--profile", "deep",
           "--max-pages", "60", "--quiet", "--json", str(report),
           "--login-url", app.base + app.login_path, "--verify-url", app.base + app.verify_path,
           "--username", app.username, "--password", PASSWORD,
           "--username-field", app.username_field, "--password-field", app.password_field,
           "--idor-username", app.second_username, "--idor-password", SECOND_PASSWORD]
    if app.csrf_field:
        cmd += ["--csrf-field", app.csrf_field]
    if app.name == "nextjs":
        # The sign-in form is a server action: only a browser can submit it.
        cmd += ["--login-browser", "--dynamic"]
    started = time.monotonic()
    proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
    if not report.exists():
        return {"app": app, "error": (proc.stderr or proc.stdout)[-2000:]}
    return {"app": app, "report": json.loads(report.read_text()),
            "seconds": round(time.monotonic() - started)}


def _judge(result: dict) -> dict:
    app: App = result["app"]
    if "error" in result:
        return {**result, "ok": False, "problems": [f"scan failed: {result['error']}"]}
    stats = result["report"].get("stats") or {}
    findings = result["report"].get("findings") or []
    problems = []
    if not stats.get("authenticated"):
        problems.append("the scan did not sign in")
    if stats.get("session_lost"):
        problems.append("the scan lost its session")
    if (stats.get("pages_crawled") or 0) < app.min_pages:
        problems.append(f"crawled {stats.get('pages_crawled')} page(s), need {app.min_pages}")
    if (stats.get("inputs_tested") or 0) < app.min_inputs:
        problems.append(f"tested {stats.get('inputs_tested')} input(s), need {app.min_inputs}")
    gated = [f for f in findings if str(f.get("severity")).lower() in GATED]
    false = [f for f in gated if f["check_id"] not in app.known_true]
    known = [f for f in gated if f["check_id"] in app.known_true]
    problems += [f"{f['severity']}: {f['check_id']} — {f.get('title')} "
                 f"({f.get('target_url')}{' ' + f['param'] if f.get('param') else ''})"
                 for f in false]
    rest = [f for f in findings if str(f.get("severity")).lower() not in GATED]
    return {**result, "ok": not problems, "problems": problems, "listed": rest,
            "known": known, "stats": stats}


def _results(judged: list[dict]) -> str:
    lines = ["# NovaScan precision suite", "",
             "Every app here is built correctly on its framework's defaults; any finding "
             "at Medium or above is a false positive. A scan must also sign in and reach "
             "the app, or its clean result means nothing.", "",
             f"_Generated {time.strftime('%Y-%m-%d')}._", "",
             "| App | Framework | Pages | Inputs | Medium+ | Low/info | Result |",
             "|---|---|--:|--:|--:|--:|---|"]
    for j in judged:
        a: App = j["app"]
        st = j.get("stats") or {}
        gated = sum(1 for p in j["problems"] if p.split(":")[0] in GATED)  # false ones
        lines.append(f"| {a.name} | {a.framework} | {st.get('pages_crawled', '—')} | "
                     f"{st.get('inputs_tested', '—')} | {gated} | {len(j.get('listed', []))} | "
                     f"{'pass' if j['ok'] else '**FAIL**'} |")
    for j in judged:
        lines += ["", f"## {j['app'].name}"]
        lines += [f"- **{p}**" for p in j["problems"]] or [
            "- No false finding at Medium or above."]
        for f in j.get("known", []):
            lines.append(f"- {f['severity']} (known true): `{f['check_id']}` — "
                         f"{j['app'].known_true[f['check_id']]}")
        for f in j.get("listed", []):
            lines.append(f"- {f['severity']}: `{f['check_id']}` — {f.get('title')}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m precision")
    parser.add_argument("--app", action="append", choices=[a.name for a in APPS])
    parser.add_argument("--no-start", action="store_true")
    parser.add_argument("-o", "--output", default=None,
                        help="Where to write the results (default: RESULTS.md for a full "
                        "run, out/RESULTS-<apps>.md for a partial one).")
    args = parser.parse_args(argv)
    apps = [a for a in APPS if not args.app or a.name in args.app]
    if args.output is None:
        # Only a run of every app may replace the committed results.
        args.output = str(ROOT / "RESULTS.md") if len(apps) == len(APPS) else str(
            OUT / f"RESULTS-{'-'.join(a.name for a in apps)}.md")
        OUT.mkdir(exist_ok=True)
    if not args.no_start:
        _up(apps)
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(apps)) as pool:
        judged = [_judge(r) for r in pool.map(_scan, apps)]
    Path(args.output).write_text(_results(judged))
    for j in judged:
        print(f"{j['app'].name:8} {'pass' if j['ok'] else 'FAIL'}")
        for p in j["problems"]:
            print(f"    {p}")
    return 0 if all(j["ok"] for j in judged) else 1


if __name__ == "__main__":
    raise SystemExit(main())
