# NovaScan testing plan

Goal: not "perfect" — no scanner finds everything — but **measured and honest**: a known
detection rate per class, near-zero false positives, identical results for identical
scans, reports that never claim more than was proved, and an explicit list of what was
not tested.

## Why the current benchmark missed the NexusLine failures

`benchmark/` scores 1.000, yet the same checks failed on a real target, because:

- we wrote both the checks and the cases (a self-graded exam);
- it is small — 24 cases over 9 of 118 finding types;
- its "safe" endpoints are clean: no CDN, WAF, rate limiter, catch-all routes, or
  slow-rendering SPA — exactly what broke on NexusLine;
- it tests detection only, not crawl, report, or repeatability.

## Layers

| layer | proves | pass rule |
|---|---|---|
| 1. Hostile-environment targets | no false positives when something other than the app answers | zero vulnerability findings on a hardened clean app placed behind: CDN error pages, a WAF block, a rate limiter, a catch-all SPA shell, a slow-rendering SPA |
| 2. External benchmarks | detection rate on cases we did not write | published per-class score on OWASP Benchmark, WAVSEP, Firing Range, DVWA, Juice Shop, crAPI; never drops between releases |
| 3. Repeatability | same input → same output | each target scanned 3× gives identical finding keys and page counts |
| 4. Report rules | the report cannot contradict itself | totals = list; nothing "fixed" unless re-tested; attestation predates the scan; a stopped scan never reads "Clean" |
| 5. Safety | safe mode is safe | a recording target fails the test if safe mode sends any login attempt, write or delete, or leaves anything cacheable for real users |
| 6. Real applications | works outside the lab | owner-confirmed truth on a real app (NexusLine); compare against OWASP ZAP and investigate every difference |
| 7. Disputes become tests | the same mistake never returns | every disputed finding becomes a test case before its fix |

## Review checklist for any new or changed check

1. Who answered — app, or CDN/WAF/rate limiter?
2. Is there a control (what a non-vulnerable page returns)?
3. Is the proof replayable by the customer?
4. Does the title match the proof ("possible" vs "confirmed")?
5. Do severity and CVSS agree, and match how established tools rate it?
6. Vulnerability, hardening, or note? Notes never affect posture or compliance.
7. Once per site or once per page?
8. Does it log in, write, or risk locking an account? Then it is destructive-gated.
9. Tests: one vulnerable case, one safe case, and the hostile-environment set.

## Release gate

Layers 1–5 pass, or no release. Layer 2 scores are published, including the weak ones.
