# NovaScan recall suite

Each target is a published, deliberately vulnerable application. Every vulnerability listed as expected was confirmed by hand on the running target and must be found; a known gap is listed with its reason and never fails the suite.

_Generated 2026-11-28._

| Target | Pages | Inputs | Expected found | Known gaps | Result |
|---|--:|--:|--:|--:|---|
| DVWA 1.10 (security: low) | 31 | 58 | 14/14 | 2 | pass |
| OWASP Juice Shop 20.4 (not signed in, browser crawl) | 20 | 48 | 7/7 | 1 | pass |

## DVWA 1.10 (security: low)

- found: SQL injection (sqli, id)
- found: Blind SQL injection (sqli_blind, id)
- found: SQL injection in the brute-force login (username)
- found: Reflected XSS (xss_r, name)
- found: Stored XSS (xss_s guestbook)
- found: DOM XSS (xss_d, default)
- found: XSS through the CSP-bypass include (csp, include)
- found: OS command injection (exec, ip)
- found: File inclusion (fi, page)
- found: Unrestricted file upload (upload)
- found: phpinfo() exposed
- found: Session fixation at sign-in
- found: Directory listing (/docs/)
- found: CSRF: the password change takes a GET with no token
- known gap: Weak session IDs: dvwaSession counts up by one. The cookie is issued only when the exercise's 'Generate' button is pressed — a POST form with no named field, which the scan does not submit (a button-only form is usually an action). Any session id the scan is issued that counts up is reported (engine-level since 2026-11-28).
- known gap: Brute force: the login never locks. Lockout is a destructive check, off unless --allow-destructive.

## OWASP Juice Shop 20.4 (not signed in, browser crawl)

- found: SQL injection in product search (q)
- found: DOM XSS (#/search, q)
- found: Directory listing (/ftp/)
- found: API documentation exposed (/api-docs)
- found: Wildcard Access-Control-Allow-Origin
- found: Open redirect past the allow-list (/redirect, to)
- found: Prometheus metrics exposed (/metrics)
- known gap: SQL injection in the JSON login (email). Confirmed by hand (' or 1=1-- signs in as admin). A signed-out crawl never submits the Angular login form, so the request is not seen; an API definition or a browser login that submits it would.
