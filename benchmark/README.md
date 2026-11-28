# NovaScan detection benchmark

A reproducible measurement of the scanner's **true-positive and false-positive
rates**, with a CI regression gate. This is the "prove it" companion to the
verification-before-reporting claim: numbers, not adjectives.

## What it is

A labeled corpus of **matched vulnerable / safe endpoint pairs**, a harness that runs
the real detection engine against every case, and an OWASP-Benchmark-style scorecard.
It measures 26 checks: the nine classic injections (SQLi incl. blind time-based on a
no-match login, XSS, path traversal, command injection, SSTI, open redirect, CSS and
mail-header injection, malformed input) and, since 2026-11-28, LDAP and NoSQL
injection, parameter pollution, SSRF, JWT signature verification, XXE, missing and
static anti-CSRF tokens, IDOR/BOLA, vertical privilege escalation, out-of-band SQL and
command injection, stored XSS, CORS, username enumeration, account lockout and
password-reset abuse (enumeration, Host-header poisoning, rate limit, token quality).

- `target.py`, `target_injection.py`, `target_access.py`, `target_auth.py`,
  `target_blind.py` — the labeled app. For each
  class, a `/vuln` endpoint that is genuinely exploitable and a `/safe` endpoint that
  defends the same input correctly. Vulnerable endpoints model the real engine (an
  RFC 4515 LDAP filter, a `$where` expression, a real lxml parser, a real fetch), never
  the scanner's own payload strings. Intentionally vulnerable; localhost only, with
  fetches and external entities confined to loopback and a fixture file.
- `corpus.py` — the ground-truth labels: each case's endpoint, class, shape and
  whether it is really vulnerable. `precision-*` cases reproduce shapes that produced
  false findings on client scans (a validation 422 echoing the bad character, a
  per-request nonce, a Next.js page echoing its URL, a public catalogue, a page both
  identities are offered, a 200 that refuses in words, a framework-defended form).
- `harness.py` — runs the measured checks through the scope-guarded engine and
  reduces the results to a per-category confusion matrix and metrics. A case has one
  of the four check shapes: `active` (inject into a parameter), `passive` (read a
  page), `site` (scan the host; the static-token check gets a fresh-session prober)
  or `flow` (two identities — `alice` the admin as the primary session, `bob` a member
  as the second — plus a credential-free caller and an in-process OAST collaborator).

**Adding a case is the regression loop.** When a client scan or another vendor's
report shows a miss or a false finding, reproduce it here as a case *before* fixing
the check; the gate then keeps it fixed.
- `scorecard.py` — renders the markdown report (`RESULTS.md`).

Each category is scored as a binary classifier over the **whole** corpus, so a check
firing on an endpoint of a different class counts as a false positive — the honest
way to measure precision, not just recall. The headline number is the **Youden
index** (recall − false-positive rate), the same summary the official OWASP Benchmark
uses: 1.0 is perfect, 0.0 is guessing.

## Run it

```bash
python -m benchmark               # print the scorecard
python -m benchmark -o RESULTS.md # regenerate the committed results
```

The current scorecard is in [RESULTS.md](RESULTS.md).

## The regression gate

`tests/test_benchmark.py` runs the benchmark in CI and fails if detection quality
regresses in either direction: recall dropping (a vulnerability went undetected) or
**any** false positive appearing (the scanner flagged correct code). Because the
target is local and deterministic, the gate is tight — a moved number is a failing
test, which is the point of keeping a benchmark at all.

## Scope, honestly

This is a **self-hosted** corpus, not a run of the official
[OWASP Benchmark](https://owasp.org/www-project-benchmark/). The official Benchmark is
a deployable Java application of ~2,700 cases and needs a Maven/Java build and a
running instance, which does not fit an in-repo unit-test gate. This corpus covers the
injection classes the engine targets and reports honest numbers for **those** — it
does not claim coverage of classes it does not test, and a perfect score reflects the
scope of this corpus, not a claim of universal perfection.

The design is deliberately the same shape as the official Benchmark (labeled cases →
per-category confusion matrix), so scoring against the real thing is an adapter, not a
rewrite: load its `expectedresults-*.csv` into `Case` objects pointed at a deployed
Benchmark instance, and the existing harness and scorecard apply unchanged. That
adapter, and a periodic run against the deployed Benchmark, are the natural next step.
