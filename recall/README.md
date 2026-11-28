# NovaScan recall suite

Deliberately vulnerable applications, scanned end to end with this checkout's code.
Each vulnerability listed as expected was confirmed by hand on the running target, and
**a scan that misses one fails the suite.**

```bash
python -m recall                 # scan every target, write RESULTS.md
python -m recall --target dvwa   # one target
python -m recall --rescore       # judge the last scans in out/ again, without rescanning
```

Results: [RESULTS.md](RESULTS.md).

## Why it exists

`benchmark/` measures checks against endpoints we wrote; `precision/` scans clean
framework apps and fails on any false finding. Neither asks the question a client's
other vendor asks: *on a real application with real vulnerabilities, did you find them?*
A client engagement's two-vendor comparison (2026-11-28) and DVWA's blind SQL injection — an open item
since the 2026-11-16 proof run — were the same bug, and only a scan of a real
vulnerable target would have caught it before a client did.

## How a scan is judged

1. **Coverage first.** The scan must sign in, keep its session, and reach a minimum
   number of pages and inputs; otherwise its result means nothing.
2. **Every expected vulnerability found.** `Expect` names the check(s) that should find
   it, the path, and the parameter where it matters.
3. **No false finding we have already fixed.** `must_not` lists false positives first
   found on this target, so they cannot return.
4. **Known gaps are listed, never failed on**, each with the reason. When one starts
   being found the results say so, and it moves to expected.

## Targets

| Target | Where | Notes |
|---|---|---|
| `dvwa` | the dev stack's `dvwa` service, 127.0.0.1:27313 | security level `low` via `--login-cookie`; `setup.php`, `security.php` and `logout.php` excluded. Its database must exist: open `/setup.php` once and press *Create / Reset Database*. |
| `juice-shop` | the dev stack's `juice-shop` service, 127.0.0.1:27312 | scanned as an anonymous visitor with a browser crawl (`--dynamic`); run with `DAST_BROWSER_CHECKS=1` so the DOM XSS is tried. |

Both targets' first scans found real misses, each fixed as a class (2026-11-28): DVWA's
blind SQL injection and its GET password-change form (CSRF); Juice Shop's open redirect
past a substring allow-list and its public Prometheus `/metrics`.
