# NovaScan

A Dynamic Application Security Testing platform. See [PLAN.md](PLAN.md) for the
full product plan and phased roadmap.

> **Phase 1** ships the safety core: the **scope manager**, the **authorization
> gate**, an append-only **audit log**, a scope-guarded **HTTP engine**, a
> control-plane API, tests proving out-of-scope/unauthorized requests are refused
> and logged, and a **docker-compose** that boots the API alongside a local
> vulnerable test app (OWASP Juice Shop).
>
> **Phase 2** hardens the HTTP engine (session/cookie persistence, custom headers,
> **per-host** rate limiting, **authenticated form-login**) and adds the **static
> crawler**: given an authorized in-scope seed it discovers links and forms and
> produces a deduplicated list of **injectable inputs** (query params + form
> fields), respecting scope on every discovered URL.
>
> **Phase 3** adds the **detection engine** and the first three checks — each with a
> mandatory verification pass that keeps false positives low: **reflected XSS**
> (CWE-79), **SQL injection** (CWE-89, error-based + boolean-based), and **security
> headers/cookies** (CWE-693, passive). Checks are network-free and drive a
> scope-guarded `Prober`, so the whole intelligence layer stays remotable. A scan
> now crawls → probes → verifies → reports findings with CWE/OWASP mapping, a
> confidence score, evidence, and a remediation note.
>
> **Phase 4** adds **reporting**: a lossless **JSON** report, a self-contained
> styled **HTML** report (every payload HTML-escaped — the report can't self-XSS),
> and a **SARIF 2.1.0** report for CI/code-scanning. Reports carry the scope +
> authorization attestation for compliance.
>
> **Phase 5** adds the **React (Vite + TypeScript) dashboard**: configure scope,
> work the authorization gate, start scans, watch status live, and view findings
> with links to the JSON/HTML/SARIF reports — completing the vertical slice from
> "authorize a target" to "read a findings report."
>
> **Phase 6** widens the **check catalog** to seven vulnerability classes, each
> verified before it reports: SQLi (CWE-89), reflected XSS (CWE-79), **path
> traversal** (CWE-22), **OS command injection** (CWE-78), **SSTI** (CWE-1336),
> **open redirect** (CWE-601), and security headers (CWE-693, passive).
>
> **Phase 2b** adds **persistence**: scope, authorizations, scans, injectable
> inputs, and findings live in a database (SQLAlchemy — SQLite by default,
> Postgres-ready via `DAST_DATABASE_URL`) and rehydrate on startup, so state
> survives a restart. The audit log stays as append-only JSONL.
>
> **Phase 7** adds **out-of-band (OAST) detection**: a self-hosted collaborator
> (`/oast/{token}`) catches server-side callbacks, and an **SSRF** check (CWE-918)
> confirms via that callback — near-certain proof for a *blind* vulnerability. Eight
> check types now ship. Payloads only ever point at our own collaborator.
>
> **Phase 8** adds the **dynamic (JS-rendering) crawler**: a headless Playwright
> Chromium discovers client-side routes, JS-injected links/forms, and XHR/fetch
> endpoints on SPAs. Scope is enforced by **request interception** — the browser
> aborts any out-of-scope request, including subresources. Behind a per-scan
> `dynamic` flag and an optional `browser` extra.
>
> **Phase 9** adds **CI/CD integration**: a self-contained `dast-scan` CLI (the
> headless scanner agent) that runs a full scan, writes JSON/SARIF/HTML reports, and
> **exits non-zero when findings breach a `--fail-on` severity** — the pipeline
> gate. Ships with a GitHub Action (`ci/github-action/`) that uploads SARIF to code
> scanning. The authorization attestation is required on the CLI too.
>
> **Phase 10** adds a **real task queue** (Arq + Redis): the API persists a scan and
> enqueues its id; a **separate worker process** picks it up, runs it, and writes
> results to the shared DB. Scans survive an API restart and scale across workers.
> Falls back to the in-process asyncio worker when `DAST_REDIS_URL` is unset.
>
> **Phase 11** makes the OOB collaborator **shared** (DB-backed), so a callback
> recorded by the API is visible to a worker polling for it — out-of-band detection
> now works behind the task queue. Adds a **blind OS command injection** check
> (CWE-78, out-of-band). Nine check types now (eight active + passive headers).
>
> **Phase 12** adds **Postgres**: the whole distributed stack runs on it verbatim
> (just change `DAST_DATABASE_URL`); compose defaults to Postgres, SQLite stays the
> zero-dependency dev default.
>
> **Phase 13** adds **API authentication**: every control-plane endpoint requires a
> Bearer **API token** (stored hashed; `/healthz` and the `/oast` callback stay
> open). Tokens are managed via `/tokens`; a bootstrap token is logged on first
> start. On by default; `DAST_AUTH_DISABLED` turns it off for dev.
>
> **Phase 14** adds **RBAC**: every token carries a role — **viewer** (read only),
> **operator** (+ configure scope, authorize targets, run scans), or **admin**
> (+ manage tokens) — enforced least-privilege on every request.
>
> **Phase 15** adds **Alembic migrations**: a baseline matching the models (verified
> — a re-autogenerate detects no drift). In production, set `DAST_SKIP_SCHEMA_CREATE=1`
> and run `alembic upgrade head`; dev/tests keep the zero-setup `create_all`.
>
> **Phase 16** adds **finding lifecycle / triage**: each finding has a stable
> cross-scan **fingerprint** and a persistent **status** (new / confirmed /
> false_positive / accepted_risk / fixed). `GET /findings` is the deduplicated
> **issues** view; `POST /findings/{fp}/triage` sets status.
>
> **Phase 17** (current) adds **retest**: `POST /findings/{fp}/retest` reconstructs
> the finding's input, re-runs its exact check through the scope+auth gate, and
> auto-sets **fixed** (gone) or **confirmed** (still there) — closing the triage
> loop. The dashboard has a per-finding *retest* button.
>
> Multi-tenancy (orgs/teams) + SSO and blind SQLi/XXE are next.

## Safety model (why this exists)

The scanner **cannot** touch anything outside an authorized target list. Two
independent gates guard every outbound request, and both must pass:

1. **Scope** — the URL must match configured allow rules (host / scheme / port /
   path, with exclusions winning). Deny-by-default.
2. **Authorization** — the target host must have an explicit, human-confirmed
   authorization record before any request is sent.

Enforcement lives at the single chokepoint `ScopeManager.guard()`, which the HTTP
engine calls before every request *and* re-checks at the wire via an httpx event
hook (so even a followed redirect is gated). Rate limiting and concurrency caps are
on by default. Every contact, refusal, authorization, and scan start/stop is
written to the append-only audit log.

## Layout

```
scanner/scope/         scope manager + authorization gate + audit log   (built)
scanner/http_engine/   scope-guarded async sender + form-login auth     (built)
scanner/inputs.py      injectable-input contract (scanner→detection)    (built)
scanner/transport.py   probe/transaction contract + Prober protocol     (built)
scanner/crawler/       static + dynamic (Playwright) crawlers            (built)
scanner/executor/      probe executor (implements Prober)               (built)
detection/engine.py    DetectionEngine facade + Finding model           (built)
detection/orchestrator.py  LocalDetectionEngine (passive+active passes) (built)
detection/checks/      8 checks: SQLi, XSS, traversal, cmdi, SSTI,
                       open-redirect, SSRF (OOB), security-headers      (built)
oast/                  out-of-band collaborator (in-memory + DB-shared) (built)
detection/payloads/    versioned payload library                        (built)
reports/               JSON + HTML + SARIF report generators            (built)
storage/               SQLAlchemy models + repository (SQLite→Postgres) (built)
migrations/            Alembic migrations (baseline in sync w/ models)  (built)
cli/                   dast-scan CLI (headless / CI scanner agent)      (built)
ci/github-action/      GitHub Action + example workflow                 (built)
worker/                Arq worker — runs queued scans (separate proc)   (built)
api/                   FastAPI control plane (+ CORS, queue seam)       (built)
ui/                    React + Vite + TS dashboard                      (built)
tests/targets/vulnapp.py   intentionally-vulnerable smoke target        (built)
tests/                 scope/engine/auth/crawler/checks/detection tests (built)
```

## Run it (Docker — one command)

```bash
docker compose up --build
```

- Dashboard:  http://localhost:45173  (the React UI)
- API:        http://localhost:48000  (interactive docs at `/docs`)
- Juice Shop: http://localhost:43000  (the intentionally-vulnerable scan target)

The compose stack runs 6 services: `api`, `worker` (Arq), `redis`, `postgres`,
`ui`, and `juice-shop`. Scans are enqueued to the worker and stored in Postgres.

> Ports 45173/48000/43000 must be free. To run the dashboard in dev mode instead:
> `cd ui && npm install && npm run dev` (it proxies `/api` → the API on :48000).

## Run it (local, without Docker)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
uvicorn api.main:app --reload --port 48000
```

## Tests

```bash
pip install -e ".[dev]"
pytest
```

The tests prove the safety guarantees: out-of-scope and unauthorized requests are
refused, never put on the wire, and audited.

## Try the gate by hand

```bash
# 1. Define scope (localhost:43000 = the Juice Shop target)
curl -X PUT localhost:48000/scope -H 'content-type: application/json' -d '{
  "rules": [{"host": "localhost", "schemes": ["http"], "ports": [43000]}]
}'

# 2. A scan is REFUSED (403) until the target is authorized
curl -i -X POST localhost:48000/scans -H 'content-type: application/json' \
  -d '{"seed_url": "http://localhost:43000/"}'

# 3. Authorize the target (the visible gate — confirm must be true)
curl -X POST localhost:48000/authorizations -H 'content-type: application/json' -d '{
  "target": "localhost", "authorized_by": "you@example.com", "confirm": true
}'

# 4. Now the scan is accepted — it crawls and extracts injectable inputs
curl -X POST localhost:48000/scans -H 'content-type: application/json' \
  -d '{"seed_url": "http://localhost:43000/", "max_depth": 2, "max_pages": 50}'

# 5. Poll the scan, then list inputs and findings
curl localhost:48000/scans/<scan_id>
curl localhost:48000/scans/<scan_id>/inputs
curl localhost:48000/scans/<scan_id>/findings   # verified vulns w/ CWE, confidence, evidence

# 6. Download reports
curl localhost:48000/scans/<scan_id>/report.json          # lossless, machine-readable
curl localhost:48000/scans/<scan_id>/report.sarif         # CI / code-scanning
curl localhost:48000/scans/<scan_id>/report.html -o report.html   # open in a browser

# 7. Inspect the audit trail
curl localhost:48000/audit
```

Pass `"active": false` to a scan for a passive-only run (security headers/cookies,
no payloads sent). Pass `"dynamic": true` to crawl JS-heavy SPAs with the headless
browser — first install the optional dependency:

```bash
pip install -e ".[browser]" && playwright install chromium
```

### Try it against the bundled vulnerable micro-app

```bash
python tests/targets/vulnapp.py 8056   # intentionally-vulnerable target on :8056
# then scope+authorize localhost:8056 and scan http://localhost:8056/
# expect: reflected XSS (CWE-79), error-based SQLi (CWE-89), missing headers (CWE-693)
```

### Authenticated scan (optional)

Pass a `login` block to log in first; the captured session cookie is reused for
the whole crawl:

```bash
curl -X POST localhost:48000/scans -H 'content-type: application/json' -d '{
  "seed_url": "http://localhost:43000/",
  "login": {
    "login_url": "http://localhost:43000/login",
    "username_field": "email", "password_field": "password",
    "username": "user@example.com", "password": "hunter2",
    "success_contains": "Logout"
  }
}'
```

## Command line (CI/CD)

The `dast-scan` CLI runs a full scan headlessly — no server needed — and fails the
build when findings breach a severity threshold:

```bash
dast-scan https://staging.example.com/ \
  --authorized-by "you@example.com" \   # required: the authorization attestation
  --fail-on high \                       # exit 1 if any High+ finding
  --sarif results.sarif --json results.json
# exit 0 = clean, 1 = gate tripped, 2 = usage/authorization error, 3 = scan failed
```

Drop [ci/github-action/](ci/github-action/) into a workflow to run it on every PR
and upload findings to GitHub code scanning.

## Running the CLI against a NovaScan server

With `--server` (or `NOVASCAN_SERVER`) the same command starts the scan on a running
NovaScan server via `POST /quickscan`, polls it, downloads the reports you asked for and
applies the same gate — the CI runner never runs the scanner itself. The token comes
from `NOVASCAN_TOKEN` (a `--token` flag works but warns: it ends up in shell history
and CI logs).

```bash
export NOVASCAN_SERVER=https://novascan.internal.example.com
export NOVASCAN_TOKEN=...            # operator-role API token
dast-scan https://staging.example.com/ --authorized-by "ci@example.com" \
  --fail-on critical --fail-on-new high \
  --exclude-path '^/logout' --rate-limit 10 --timeout 1800 \
  --sarif results.sarif --json results.json
```

- Exit codes are the local ones: 401/403 and 422 (including "has not been verified")
  are `2`; connection errors, `failed`/`refused`/`cancelled` scans and `--timeout` are
  `3`; a `stopped` scan (time/request budget) gates normally but warns that the results
  are partial. `--fail-on-new` trips only on findings the server diff marks new or
  regressed (with no earlier scan of the target, every finding is new). Both gates skip
  findings the server has triaged `false_positive` or `accepted_risk` (and say how many
  on stderr); `--include-triaged` counts them again. Ctrl-C/SIGTERM
  and `--timeout` cancel the server-side scan (keep it running with
  `--no-cancel-on-timeout`) and exit `130`/`3`.
- `--openapi`, `--postman`, `--har`, `--idor-*` and `--oauth-*` are local-only and refused.
- TLS is verified; use `--ca-bundle ca.pem` for a private CA. `--insecure` exists but
  warns loudly.
- Script an existing scan: `dast-scan remote status|cancel SCAN_ID`,
  `dast-scan remote wait SCAN_ID [--fail-on high] [--timeout S]` (never cancels) and
  `dast-scan remote report SCAN_ID --format json|sarif|html|junit|pdf -o PATH`.

GitHub Actions, with the server URL and token stored as repository secrets (or use
[ci/github-action/example-workflow-remote.yml](ci/github-action/example-workflow-remote.yml)):

```yaml
- name: DAST scan (remote)
  env:
    NOVASCAN_SERVER: ${{ secrets.NOVASCAN_SERVER }}
    NOVASCAN_TOKEN: ${{ secrets.NOVASCAN_TOKEN }}
  run: |
    pip install "dast-scanner @ git+https://github.com/your-org/dast-scanner@main"
    dast-scan "https://staging.example.com/" --authorized-by "${{ github.actor }}" \
      --fail-on high --timeout 1800 --sarif dast-results.sarif
```

## GitLab CI and Jenkins

The same remote-mode gate ships as ready-to-copy configs for other CI systems, each
running `dast-scan` against a NovaScan server, gating on `--fail-on-new high` and
archiving the SARIF/JSON report:

- [ci/gitlab/.gitlab-ci.yml](ci/gitlab/.gitlab-ci.yml) — set `NOVASCAN_SERVER` and a
  **masked** `NOVASCAN_TOKEN` as CI/CD variables (and `DAST_TARGET`); the SARIF report
  is exposed as a `sast` report artifact.
- [ci/jenkins/Jenkinsfile](ci/jenkins/Jenkinsfile) — a declarative pipeline that takes
  the token from a `novascan-token` Jenkins credential, sets `NOVASCAN_SERVER` /
  `DAST_TARGET` in `environment`, and archives the report in `post`.

Both keep secrets out of the file: the token is read from the environment (never a
`--token` flag, which would land in the build log), sourced from a masked CI variable
or a Jenkins credential.

## Database migrations (production)

Dev and tests create the schema automatically (`create_all`). In production, manage
it with Alembic instead:

```bash
export DAST_DATABASE_URL=postgresql+psycopg://user:pass@host/dast
export DAST_SKIP_SCHEMA_CREATE=1     # app no longer auto-creates tables
alembic upgrade head                 # apply migrations, then start the API/worker
```

Already have a `create_all`-built DB? `alembic stamp head` to adopt migrations
without re-running the baseline.

## Legal / authorized use only

This is authorized security-testing tooling. Only scan systems you own or have
explicit written permission to test. The scope + authorization gates and the audit
log exist to enforce and evidence that.
