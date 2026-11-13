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
> gate. Ships CI templates (GitHub Actions, GitLab, Jenkins, Azure DevOps, Bitbucket)
> that scan a saved target and upload SARIF to code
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
ci/                    CI templates: GitHub, GitLab, Jenkins, Azure, Bitbucket (built)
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

- Dashboard:  http://localhost:27310  (the React UI)
- API:        http://localhost:27311  (interactive docs at `/docs`)
- Juice Shop: http://localhost:27312  (the intentionally-vulnerable scan target)
- DVWA:       http://localhost:27313  (a second vulnerable target)

The compose stack runs 7 services: `api`, `worker` (Arq), `redis`, `postgres`,
`ui`, and two scan targets, `juice-shop` and `dvwa`. Scans are enqueued to the worker
and stored in Postgres.

> The stack takes its own port block, 27310–27314, so it runs beside other
> projects. If one of them is taken anyway, set `DAST_UI_PORT`, `DAST_API_PORT`,
> `DAST_JUICE_SHOP_PORT` or `DAST_DVWA_PORT` in `.env` (see `.env.example`) and run
> `docker compose up -d --build`. To run the dashboard in dev mode instead:
> `cd ui && npm install && npm run dev` — it serves on :27314 and proxies `/api` →
> the API on :27311.
>
> Client bundles (`tools/client_templates/`) keep 45173/48000: installs already in
> the field use them.

## Run it (local, without Docker)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
uvicorn api.main:app --reload --port 27311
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
# 1. Define scope (localhost:27312 = the Juice Shop target)
curl -X PUT localhost:27311/scope -H 'content-type: application/json' -d '{
  "rules": [{"host": "localhost", "schemes": ["http"], "ports": [27312]}]
}'

# 2. A scan is REFUSED (403) until the target is authorized
curl -i -X POST localhost:27311/scans -H 'content-type: application/json' \
  -d '{"seed_url": "http://localhost:27312/"}'

# 3. Authorize the target (the visible gate — confirm must be true)
curl -X POST localhost:27311/authorizations -H 'content-type: application/json' -d '{
  "target": "localhost", "authorized_by": "you@example.com", "confirm": true
}'

# 4. Now the scan is accepted — it crawls and extracts injectable inputs
curl -X POST localhost:27311/scans -H 'content-type: application/json' \
  -d '{"seed_url": "http://localhost:27312/", "max_depth": 2, "max_pages": 50}'

# 5. Poll the scan, then list inputs and findings
curl localhost:27311/scans/<scan_id>
curl localhost:27311/scans/<scan_id>/inputs
curl localhost:27311/scans/<scan_id>/findings   # verified vulns w/ CWE, confidence, evidence

# 6. Download reports
curl localhost:27311/scans/<scan_id>/report.json          # lossless, machine-readable
curl localhost:27311/scans/<scan_id>/report.sarif         # CI / code-scanning
curl localhost:27311/scans/<scan_id>/report.html -o report.html   # open in a browser

# 7. Inspect the audit trail
curl localhost:27311/audit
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
curl -X POST localhost:27311/scans -H 'content-type: application/json' -d '{
  "seed_url": "http://localhost:27312/",
  "login": {
    "login_url": "http://localhost:27312/login",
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
# exit 0 = clean, 1 = gate tripped, 2 = usage/authorization error,
#      3 = scan failed or did not complete (stopped early, lost its login); its reports
#          are still written. --allow-partial gates a partial scan as 0/1 instead.
```

Drop [ci/github-action/](ci/github-action/) into a workflow to run it on every PR
and upload findings to GitHub code scanning.

## Running scans in CI/CD pipelines

Pipelines scan a **saved target** by name. Register the application or API once (in the
dashboard under **Targets**, or by saving from **New scan**) with its login and, for an
API, its OpenAPI / Postman / HAR definition — all stored encrypted. The pipeline then
starts a scan of it on the server; the runner never runs the scanner itself and needs
nothing installed but Python and `curl`.

The runner downloads a single dependency-free client from the server (standard-library
Python — no `pip install`):

```bash
curl -fsS -H "Authorization: Bearer $NOVASCAN_TOKEN" \
  "$NOVASCAN_SERVER/downloads/novascan-ci.py" -o novascan-ci.py
python3 novascan-ci.py --saved-target orders-api \
  --api-definition openapi.yaml \      # optional: test the spec from this commit
  --fail-on-new high \                  # fail only on new/regressed High+ findings
  --sarif novascan.sarif --junit novascan.xml
# exit 0 = clean, 1 = gate tripped, 2 = usage/token error, 130 = interrupted,
#      3 = scan failed or did not complete (stopped early, lost its login, never reached
#          the target); reports are still downloaded. --allow-partial: gate it as 0/1.
```

- `--fail-on-new` trips only on findings the server diff marks new or regressed since
  the target's last scan; `--fail-on` gates on absolute severity. Both skip findings
  triaged `false_positive`/`accepted_risk` unless `--include-triaged`.
- Reports: `--sarif`, `--junit`, `--json`, `--html`, `--pdf`. `NOVASCAN_TOKEN` is read
  from the environment only (never a flag, which would land in build logs).
- `--target-url URL --authorized-by WHO` scans a URL directly instead of a saved
  target; `--auth-header-env Authorization=APP_TOKEN` sends a header from a CI secret.
- Ctrl-C / SIGTERM and `--timeout` cancel the server-side scan (keep it running with
  `--no-cancel-on-timeout`). TLS is verified; `--ca-bundle ca.pem` for a private CA.

Ready-to-copy templates live in [ci/](ci/) for **GitHub Actions**
([action](ci/github-action/action.yml), [example](ci/github-action/example-workflow.yml)),
**GitLab** ([.gitlab-ci.yml](ci/gitlab/.gitlab-ci.yml)),
**Jenkins** ([Jenkinsfile](ci/jenkins/Jenkinsfile)),
**Azure DevOps** ([azure-pipelines.yml](ci/azure-devops/azure-pipelines.yml)) and
**Bitbucket** ([bitbucket-pipelines.yml](ci/bitbucket/bitbucket-pipelines.yml)). Each
stores `NOVASCAN_SERVER` and a secret `NOVASCAN_TOKEN` as CI variables and gates on
new High+ findings.

### Scanning APIs

Point a scan at an API's base URL and give it the API's definition instead of relying on
a crawl (modern JSON APIs spider to almost nothing): **OpenAPI 3 / Swagger 2**, a
**Postman v2.1** collection (optionally with an environment export), or a **HAR** capture.
Every endpoint and parameter it declares becomes injectable surface the full check
catalog runs against. Attach it in **New scan → API definition**, on a saved **Target**,
or from the CLI (`--openapi` / `--postman` / `--har`) and CI (`--api-definition`).

### Scanning a URL directly from the CLI

Without a saved target, `dast-scan --server URL` (or `NOVASCAN_SERVER`) starts a scan of
a URL via `POST /quickscan` and gates it the same way — see
`dast-scan --server URL https://staging.example.com/ --authorized-by ci@example.com
--fail-on high`. `--openapi`/`--postman`/`--har`, OAuth2 and the second (IDOR) identity
are uploaded with the scan. Script an existing scan with `dast-scan remote
status|wait|cancel|report SCAN_ID`.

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
