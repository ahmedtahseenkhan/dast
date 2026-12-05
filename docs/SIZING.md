# Sizing NovaScan for a fleet of applications and pipelines

The [Getting-started hardware note](../tools/client_templates/START_HERE.md) sizes one
evaluator scanning one target at a time. This document sizes a real deployment: many
web applications and APIs, scheduled scans, and scans fired from CI/CD pipelines.

Everything here is a starting point you tune against your own targets. NovaScan is
horizontally scalable — scans are queued in Redis and persisted in Postgres, and any
number of worker processes pull from the queue — so you scale throughput by adding
workers, not by resizing one machine.

## How the pieces use resources

| Service | What it costs | Scales by |
|---|---|---|
| **api** | Small and steady (~250 MB). Serves the dashboard/REST API; does not scan. | Usually one instance is plenty. Add replicas only for many concurrent dashboard users; the scheduler self-elects one leader via a DB lease. |
| **worker** | **This is where scans run.** Each concurrent scan is one crawl + the check catalog over every input. A JS-rendering (dynamic) scan also runs a headless Chromium — the memory spike, ~300–700 MB per concurrent dynamic scan. | `DAST_WORKER_CONCURRENCY` (scans per worker, default 4) × worker replicas. |
| **postgres** | Grows with scan history and findings. Modest CPU. | Give it a persistent volume and back it up. |
| **redis** | Tiny (the job queue and OOB callbacks). | One instance. |

## The one number that matters: concurrent scans

Total scans that can run at once = `DAST_WORKER_CONCURRENCY` × number of `worker`
replicas. Everything else follows from it.

- **Non-dynamic (no JS rendering):** budget **~0.5 CPU and ~0.5 GB RAM per concurrent
  scan**. These are network-bound (waiting on the target), so you can pack more of
  them per core than a CPU benchmark suggests.
- **Dynamic (JS/SPA rendering):** budget **~1 CPU and ~1 GB RAM per concurrent scan**
  for the headless browser.

So a worker at the default `DAST_WORKER_CONCURRENCY=4` running mostly dynamic scans
wants ~4 CPU / ~4–6 GB RAM. Two such workers double it, and so on.

### Add workers, don't grow one

```bash
# Four workers × 4 concurrency = 16 concurrent scans.
docker compose up -d --scale worker=4
```

Set per-worker concurrency in `.env`:

```
DAST_WORKER_CONCURRENCY=6
```

Workers are safe to scale: the queue lease and per-scan row locking mean two workers
never run the same scan, and a worker that dies mid-scan has its scan reaped and
requeued.

## Worked example: ~50 web apps, ~25 APIs, 10–15 pipeline scans/month

This is a typical mid-size rollout. The workload splits into two very different
shapes:

**Scheduled coverage scans (the 50 apps + 25 APIs).** Spread them out — there is no
value in scanning all 75 at 03:00. A weekly deep scan of each, staggered across the
week and overnight, is roughly `75 / 7 ≈ 11` scans per night. Even at a slow 30
minutes each, **2–3 concurrent scans clear that in a couple of hours.** One worker at
the default concurrency of 4 is enough, with headroom.

**Pipeline scans (10–15/month).** These are latency-sensitive — a developer is
waiting on the result — but low in volume and usually **light**: point them at the
changed service's API definition and use `--profile light` or a page cap so they
finish in minutes, not the full overnight depth. 10–15 per month is well under one
per day; they essentially never collide with each other. What matters is that a
pipeline scan is not stuck behind a long overnight scan — keep at least one worker
slot free during business hours, or run a second worker replica so a CI scan always
has a slot.

**A sensible starting point for this size:**

| | Value |
|---|---|
| Worker replicas | 2 |
| `DAST_WORKER_CONCURRENCY` | 4 (→ 8 concurrent scans) |
| Host CPU | 8 cores |
| Host RAM | 16 GB |
| Postgres disk | 20 GB to start; watch growth |

That comfortably covers the nightly coverage window and leaves slots for pipeline
scans during the day. Scale `worker` up if the queue backs up (scans sit in
`queued`), down if workers idle.

## Keeping scans fast

- **Use `light` profile and API definitions in CI.** A pipeline scan that imports the
  service's OpenAPI/Postman file and runs `light` tests exactly the changed surface in
  minutes, instead of crawling the whole app. See [the CI templates](../ci/).
- **Cap page budget and depth** on large apps (`--max-pages`, `--max-depth`) so one
  sprawling target can't monopolise a worker slot.
- **Rate-limit against fragile targets** (`rate_limit_rps`) so a scan doesn't trip a
  WAF or exhaust a staging box — this trades wall-clock for politeness.
- **The active pass tests several inputs at once** — `DAST_ACTIVE_CONCURRENCY`, 1-8,
  default 5, the engine's own cap on requests in flight. The rate limit and that cap
  still bound the traffic; this only fills the slots they allow, which one input at a
  time never did (a target answering in ~1 s ran at two tests a minute). Set it to 1
  for a target that must see one request at a time. A check that reads response times
  always has the wire to itself, whatever the setting.
- **Per-target speed and limits.** The environment values above are defaults. A scan,
  saved target, schedule or group scan can set its own tests at once, browser pages at
  once, time limit (up to `DAST_SCAN_TIMEOUT_SECONDS`) and request budget (up to
  `DAST_SCAN_REQUEST_BUDGET_MAX`) in **Speed and limits** on the New scan page, the
  API's `speed` object, or the CLI's `--concurrency`, `--time-limit` and
  `--request-budget`. A fragile production target can run one test at a time while a
  staging target runs eight, on the same deployment.
- **Use a focused scan policy for re-tests and CI gates.** A policy that runs only the
  checks that matter (Cross-site scripting, SQL injection, a compliance framework, or
  your own) sends far fewer requests. On DVWA the Cross-site scripting policy took
  56 seconds and 132 requests against 11 minutes and 4,931 for a full scan, and found
  every XSS the full scan found; the SQL injection policy took 5.5 minutes and found
  every SQL injection it found.
- **Reserve dynamic (JS) rendering** for apps that actually need it. It is the biggest
  per-scan cost; most server-rendered apps and all API-definition scans don't use it.
- **Raise the scan/job timeouts together** (`DAST_SCAN_TIMEOUT_SECONDS` /
  `DAST_JOB_TIMEOUT_SECONDS`) only for genuinely huge targets — see the note in
  `docker-compose.yml`. The job timeout must stay above the scan timeout.

## When to move Postgres off-box

The bundled `postgres` container is fine for a single host. For a larger or more
critical deployment, point `DAST_DATABASE_URL` at a managed Postgres (with backups and
failover) and run the `api`/`worker` containers stateless against it. Nothing else
changes; the schema is managed by Alembic (`alembic upgrade head`).

## Air-gapped / offline installs

The only outbound network NovaScan needs is the CVE intel refresh (OSV/NVD). It falls
back to the bundled seed feed when offline, so an air-gapped install works unchanged —
findings that depend on the very latest CVEs are simply as fresh as the last feed
update you loaded. Everything else (scanning, reports, CI) is fully local.
