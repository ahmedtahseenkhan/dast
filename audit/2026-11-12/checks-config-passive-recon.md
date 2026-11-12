# NovaScan audit: config / passive / recon / mobile checks

Scope: detection/checks/{security_headers, legacy_headers, csp_analysis, cors, host_validation, http_methods, transport_security, server_config, sensitive_files, content_discovery, info_disclosure, known_components, _components, client_side, sri, flash_content, subdomain_takeover, cache_poisoning}.py, plus the out-of-registry producers in api/state.py, recon/findings.py, recon/cloud_storage.py, recon/email_security.py and mobile/static.py.

The repository was not touched. "(reproduced)" marks behaviour I confirmed in-process with `.venv/bin/python` on synthetic HttpTransactions, with no network traffic.

Line numbers refer to the current working tree. api/state.py and scanner/tls_probe.py differ from HEAD only where noted. reports/html_report.py also has an uncommitted provenance change: at HEAD, every finding without a transaction rendered as "confirmed out-of-band". The working tree now chooses the wording by `location`, but the labels are still wrong for several of the ids below.

## How the orchestrator handles these findings

- **Fetching.** The passive pass GETs `canonical_endpoint(url)`, which strips the query string (orchestrator.py:421-425; inputs.py:33-40).
- **No status filter.** Every passive check runs on any response that has a transaction. `ok` only means a transaction exists (transport.py:73-75). So 3xx, 404, 5xx, CDN 52x pages and WAF 403 pages are all inspected.
- **CVSS stamping.** When a finding has no CVSS, the check's class-level CVSS is stamped on (`_scored`, orchestrator.py:380-393).
- **Dedup.** `_finalize` dedups on `(check_id, target_url, param, location)`. On a confidence tie it keeps the first finding (orchestrator.py:454-464).

---

### security-headers — detection/checks/security_headers.py:66
- passive · severity: LOW static (L68) · cvss: WEAK_HARDENING 4.3 (stamped) · CWE-693 · A05:2021 · emitted per: endpoint (it also runs on API scans; it is not in _API_EXCLUDED, orchestrator.py:210)
- positive condition: any of these is true (L44-58):
  - no CSP header
  - no HSTS on an https URL
  - X-Content-Type-Options is not `nosniff`
  - no X-Frame-Options and no CSP `frame-ancestors`
  - no Referrer-Policy
  - no Permissions-Policy
  - no Content-Type
- signal: header
- proof attached: no transaction · evidence {missing, present_headers} · verified=True hardcoded (L77) · confidence 1.0 const · location "header"
- C1:
  - Whatever response came back is scored as the app's header policy: Cloudflare 52x/1020/challenge pages, 3xx, 404, and 204/304 (which legitimately carry no Content-Type).
  - A CSP delivered by `<meta http-equiv>` is ignored (L44).
  - JSON endpoints are told to add CSP, XFO and Permissions-Policy.
  - existing guards: none
- C2: the title says "missing or weak", but nothing checks header values except `nosniff`.
- C4/C7: one site-wide policy becomes N findings (26 on the client site). Permissions-Policy is also reported again by missing-feature-policy.
- other defects: none
- VERDICT: FP-PRONE — one site-wide policy is reported per endpoint, including on responses the app did not produce.

### insecure-cookie — security_headers.py:85
- passive · LOW static · WEAK_HARDENING 4.3 (stamped) · CWE-614 · A05 · emitted per: endpoint
- positive condition: the substring "secure", "httponly" or "samesite" is missing from the Set-Cookie value (L101-112). httpx joins multiple Set-Cookie headers with ", " (executor.py:86), so this is one judgement over all cookies at once.
- signal: cookie
- proof attached: no tx · evidence {missing_attributes}, no cookie name · verified=True (L96) · conf 1.0 · "cookie"
- C1:
  - One compliant cookie hides a broken one. For example, Cloudflare's `__cf_bm` (HttpOnly; Secure; SameSite=None) makes a flagless app cookie pass.
  - A `__Secure-` name prefix satisfies the "secure" test.
  - CSRF cookies that are meant to be readable by JS (XSRF-TOKEN, csrftoken) are flagged for missing HttpOnly.
  - existing guards: none
- C2: the evidence does not say which cookie. CWE-614 (missing Secure) is used even when only HttpOnly or SameSite is missing.
- C4/C7: repeated on every page that sets a cookie.
- other defects: missed detection (reproduced). `sid=…; HttpOnly; Secure; SameSite=Lax, tracking=2; Path=/` produces no finding.
- VERDICT: WRONG — a merged header cannot be judged cookie by cookie.

### missing-x-xss-protection — legacy_headers.py:41
- passive · INFO static (L70) · NO_IMPACT 0.0 · CWE-693 · A05 · emitted per: endpoint
- positive condition: the header is absent (L37) and content-type contains "html". A missing content-type defaults to "html" (L32).
- signal: header
- proof attached: no tx · {note} · verified=True (L79) · conf 1.0 · "header"
- C1: because of the L32 default it also fires on redirects, 204 responses and CDN pages. · guards: L32 only
- C2: verified=True on an absence inflates the report's "N% carry verified evidence" figure (html_report `_analysis`).
- C4/C7:
  - Absence is the recommended state; the remediation text says so itself.
  - CWE-693 maps to compliance controls (mappings.py:140), so each one becomes a compliance GAP even at INFO (compliance/model.py:158-161).
  - Emitted once per page: 26 on the client site.
- other defects: none
- VERDICT: WRONG — it reports correct configuration as a finding, once per page.

### missing-feature-policy — legacy_headers.py:54
- passive · INFO · NO_IMPACT · CWE-693 · A05 · emitted per: endpoint
- positive condition: neither Feature-Policy nor Permissions-Policy is present (L50).
- signal: header
- proof attached: no tx · {note} · verified=True · conf 1.0 · "header"
- C1: same L32 default as above. · guards: L32 only
- C2: none
- C4/C7: duplicates the Permissions-Policy item of security-headers on the same page (security_headers.py:55). Emitted per page, and counted as a compliance gap.
- other defects: none
- VERDICT: WRONG — duplicate of an existing finding.

### csp-unsafe-inline — csp_analysis.py:76
- passive · LOW static (L52) · WEAK_HARDENING (stamped) · CWE-693 · A05 · emitted per: endpoint
- positive condition: `'unsafe-inline'` appears in script-src, style-src or default-src (L70-80).
- signal: header
- proof attached: no tx · {policy, directive, value} · verified=True (L65) · conf 0.9 const · "header"
- C1:
  - Browsers ignore `'unsafe-inline'` when the same directive also has a nonce, a hash or `'strict-dynamic'`. The check doesn't know this (reproduced): Google's recommended backward-compatible strict CSP is flagged.
  - default-src is flagged even when script-src overrides it.
  - style-src `'unsafe-inline'`, which many Next.js / CSS-in-JS apps need, gets the same title as the script-src case.
  - httpx merges multiple CSP headers with ", ", but the parser splits only on ";" (L24), so the second policy is parsed wrongly.
  - existing guards: none
- C2: the title implies a script risk whichever directive matched.
- C4/C7: emitted per page. The three directives collapse into one finding per page through dedup, so only the first directive survives in the evidence.
- other defects: none
- VERDICT: FP-PRONE

### csp-unsafe-eval — csp_analysis.py:83
- passive · LOW · WEAK_HARDENING · CWE-693 · A05 · emitted per: endpoint
- positive condition: `'unsafe-eval'` appears in script-src, style-src or default-src (L81-87).
- signal: header
- proof attached: no tx · {policy, directive, value} · verified=True · conf 0.9 · "header"
- C1: default-src is flagged even when script-src overrides it.
- C2: none
- C4/C7: per page.
- other defects: none
- VERDICT: SOUND, apart from the per-page multiplicity.

### csp-arbitrary-source — csp_analysis.py:94
- passive · LOW · WEAK_HARDENING · CWE-693 · A05 · emitted per: endpoint
- positive condition: script-src, style-src or default-src contains one of `* http: https: data: http://* https://*` (L18, L90-99).
- signal: header
- proof attached: no tx · {policy, directive, value} · verified=True · conf 0.9 · "header"
- C1: `https:` next to `'strict-dynamic'` is ignored by CSP3 browsers (reproduced: a false positive). `data:` in style-src does not mean arbitrary links can be loaded.
- C2: none
- C4/C7: per page.
- other defects: none
- VERDICT: FP-PRONE

### csp-base-uri — csp_analysis.py:105
- passive · LOW · WEAK_HARDENING · CWE-693 · A05 · emitted per: endpoint
- positive condition: base-uri is present and allows an arbitrary source (L102-110).
- signal: header
- proof attached: no tx · {policy, directive, value} · verified=True · conf 0.9 · "header"
- C1: none found
- C2: none
- C4/C7: per page. A missing base-uri is never flagged (missed detection).
- other defects: none
- VERDICT: SOUND, apart from the per-page multiplicity.

### csp-frame-ancestors — csp_analysis.py:116
- passive · LOW · WEAK_HARDENING · CWE-1021 · A05 · emitted per: endpoint
- positive condition: frame-ancestors allows an arbitrary source (L113-120).
- signal: header
- proof attached: no tx · {policy, directive, value} · verified=True · conf 0.9 · "header"
- C1: none found
- C2: none
- C4/C7: per page.
- other defects: none
- VERDICT: SOUND, apart from the per-page multiplicity.

### cors-misconfiguration — cors.py:79
- site · severity computed by `_classify` (L99-113):
  - HIGH: the origin is reflected with credentials, or `null` is allowed with credentials
  - MEDIUM: the origin is reflected without credentials, or `*` with credentials
  - LOW: `*`
- cvss: CORS_MISCONFIG 7.4 on every branch (stamped) · CWE-942 · A05 · emitted per: endpoint (the root plus up to 7 sampled endpoints, L55-63)
- positive condition: a GET is sent with Origin set to the probe origin, then to "null" (L66). The first response that classifies is returned.
- signal: header
- proof attached: the transaction is available (L72) but not attached · {sent_origin, ACAO, ACAC, detail} · verified=True (L95) · conf 0.9 · "header"
- C1: ACAO `*` on static assets or public APIs is intended configuration. The status code is not checked, so an error or WAF page with ACAO counts. · guards: none
- C2:
  - `*` with credentials is rated MEDIUM, but browsers refuse that combination, so it cannot be exploited.
  - Reflection without credentials is rated MEDIUM with a C:H/S:C vector, although no credentialed read is possible.
- C4/C7: one CORS middleware produces up to 8 findings.
- other defects: none
- VERDICT: OVER-CLAIMS

### dns-rebinding — host_validation.py:77
- site · LOW static · REDIRECT_PHISHING 6.1 (stamped) · CWE-350 · A05 · emitted per: host
- positive condition (L39-45, L60-74):
  - a baseline GET returns <400, and
  - a GET with `Host: dast-rebind-probe.invalid` also returns <400, with the same status and a body length within 15%.
- signal: body-diff (status and length only)
- proof attached: no tx · {forged_host, baseline_status, forged_status, note}; no lengths and no bodies · verified=True (L97) · conf 0.8 · "header" (the report says "observed from the response headers", which is wrong)
- C1:
  - The probe sends SNI = the real host with a forged Host header. A real rebinding attack sends the attacker's name in both Host and SNI, so over HTTPS the certificate check fails and the attack doesn't work.
  - Behind a CDN, the rebound IP is a shared edge that routes on Host/SNI, so the attacker's name reaches nothing.
  - Any nginx default_server or single-vhost origin fires this.
  - Two 3xx responses of similar length match even when one redirects to the canonical host (correct) and the other to the forged host, because Location is not compared.
  - guards: L61 and L72 (<400)
- C2: the title "DNS rebinding" names an attack. What was actually observed is that the default virtual host answers an unknown Host. Rebinding matters for services the victim's network can reach; a public site doesn't need it.
- C4/C7: per host (fine).
- other defects: none
- VERDICT: OVER-CLAIMS

### access-by-ip — host_validation.py:105
- site · LOW · REDIRECT_PHISHING 6.1 (stamped) · CWE-16 · A05 · emitted per: host
- positive condition: the host in the operator's own base_url is an IP literal (L101-102), and the baseline returned <400. No request by IP is ever made for a hostname target.
- signal: inference (from the scan input)
- proof attached: no tx · {ip, note} · verified=True (L122) · conf 0.9 · "transport" (the report says "a TLS handshake", but none was made)
- C1: tautological. It fires whenever someone scans by IP, and it never detects a hostname site that is also reachable by IP. · guards: none
- C2: verified=True for a fact about the scan input.
- C4/C7: none
- other defects: none
- VERDICT: WRONG

### dangerous-http-methods — http_methods.py:67
- site · MEDIUM static · custom `_WRITE_METHODS` (C:L/I:H) 8.2 · CWE-650 · A05 · emitted per: host
- positive condition: the Allow header returned by `OPTIONS /` lists PUT, DELETE, PATCH, CONNECT or a WebDAV verb (L26, L57), and a second OPTIONS lists at least one of them again (L61-63).
- signal: header
- proof attached: no tx · {allowed_methods, dangerous_methods, note, verification} · verified=False (L87) · conf 0.9 · "server"
- C1: the status of the OPTIONS response is never checked, so an Allow header on a 405, 403 or WAF page counts. REST roots legitimately advertise verbs that are access-controlled. · guards: L101
- C2: the title says the methods are "enabled" when they were only advertised. L62 accepts a single repeated method but reports the whole first list.
- C4/C7: none
- other defects: none
- VERDICT: OVER-CLAIMS. verified=False is honest, but the title, the MEDIUM severity and the 8.2 score are all based on reading one header.

### insecure-transport — transport_security.py:84 (titles at L49, L62, L72)
- passive · LOW static · PASSIVE_INTERCEPTION 4.8 (stamped) · CWE-319 · A02 · emitted per: endpoint
- positive condition, any of:
  - (a) the URL scheme is http (L45)
  - (b) an https page has `<form action="http://…">` (L56)
  - (c) an https page has any `src=` or `href="http://…"` (L22-24, L57)
- signal: body-marker / URL scheme
- proof attached: no tx · URL lists · verified=True (L95) · conf 0.9 · "transport" (the report says "a TLS handshake", which is wrong)
- C1:
  - (a) fires on an http URL that only 301-redirects to https, e.g. Cloudflare "Always Use HTTPS"; the status is not checked.
  - (c) fires on `<a href>` navigation links and canonical links, which are not mixed content (reproduced).
  - guards: none
- C2: plain anchor links are reported as "Mixed content — insecure resources".
- C4/C7: per page.
- other defects: (b) and (c) share a dedup key, so when a page has a plaintext form the mixed-content finding is dropped (reproduced).
- VERDICT: FP-PRONE

### secret-in-url — transport_security.py:127
- passive · LOW · INFO_DISCLOSURE 5.3 (stamped) · CWE-598 · A04 · emitted per: endpoint
- positive condition: the URL carries user:pass userinfo (L109), or a query parameter from the secret/session name lists with a non-empty value (L111-117).
- signal: inference (from the URL)
- proof attached: no tx · parameter names only · verified=True · conf 0.85 · "url"
- C1: a credential the operator put in the seed URL is attributed to the app.
- C2: a value like `auth=google` is titled "URL contains a session identifier".
- C4/C7: none
- other defects: the passive pass strips the query before fetching (orchestrator.py:421-425), so the query branch never runs in a real scan.
- VERDICT: WRONG — the main branch is dead in practice.

### robots-disclosure — server_config.py:92
- site · INFO · INFO_DISCLOSURE 5.3 (explicit, L97) · CWE-200 · A05 · emitted per: host
- positive condition: robots.txt returns 200, its content-type is not text/html, and it has at least one Disallow line (L85-89).
- signal: body-marker
- proof attached: transaction attached · verified=True · conf 0.95 · "path"
- C1: none found · guards: L85 (rejects an HTML soft-404)
- C2: none
- C4/C7: an INFO observation carrying CWE-200 and 5.3, so it becomes a compliance gap.
- other defects: none
- VERDICT: SOUND detection, over-classified (C4).

### permissive-cross-domain-policy — server_config.py:132
- site · MEDIUM · CORS_MISCONFIG 7.4 · CWE-942 · A05 · emitted per: file
- positive condition: crossdomain.xml or clientaccesspolicy.xml returns 200 and matches the wildcard regex (L42-48, L128).
- signal: body-marker
- proof attached: transaction attached · verified=True · conf 0.9 · "path"
- C1: none found
- C2: it claims any origin can read authenticated responses, but Flash and Silverlight don't run in any current browser. flash_content.py rates the same plugin INFO with a 0.0 score, so the two are inconsistent.
- C4/C7: none
- other defects: none
- VERDICT: OVER-CLAIMS

### directory-listing — server_config.py:174
- site · LOW · INFO_DISCLOSURE · CWE-548 · A05 · emitted per: path (7 fixed paths)
- positive condition: 200 and an autoindex signature (L36-40, L167).
- signal: body-marker
- proof attached: transaction attached · verified=True · conf 0.9 · "path"
- C1: none found
- C2: none
- C4/C7: none
- other defects: none
- VERDICT: SOUND

### http-trace-enabled — server_config.py:213
- site · LOW · WEAK_HARDENING · CWE-16 · A05 · emitted per: method per host
- positive condition: TRACE or TRACK returns 200, and the body echoes `x-dast-trace` or has the method name in its first 64 characters (L209-210).
- signal: body-marker
- proof attached: transaction attached · verified=True · conf 0.9 · "transport"
- C1: the echo could come from a load balancer or CDN rather than the app; nothing attributes it.
- C2: the "Cross-Site Tracing lever" wording overstates it slightly: browsers block TRACE from fetch/XHR.
- C4/C7: none
- other defects: none
- VERDICT: SOUND (mild over-claim).

### security-txt-missing — server_config.py:253
- site · INFO · INFO_DISCLOSURE 5.3 (explicit) · CWE-200 · A05 · emitted per: host
- positive condition: neither location returns 200 with "contact:", and at least one probe got an HTTP response of any kind (L241-249).
- signal: status-code / body-marker
- proof attached: no tx · {note} · verified=True (L271) · conf 0.9 · "path"
- C1: redirects are not followed (follow_redirects=False), so a 301 to a central security.txt, which RFC 9116 allows, reads as "missing". A WAF challenge, a 5xx or a 429 still counts as "reached" (L245). · guards: L249
- C2: none
- C4/C7: a best-practice note carries CWE-200 "exposure of sensitive information", although an absent file exposes nothing. It also carries 5.3 and becomes a compliance gap.
- other defects: none
- VERDICT: OVER-CLAIMS / FP-PRONE

### sensitive-file-exposure — sensitive_files.py:138
- site · severity per path: HIGH, MEDIUM or LOW (L47-102) · cvss: REMOTE_FILE_READ 7.5 when HIGH, otherwise CONFIG_FILE_READ 5.3 (L39) · CWE-538 · A05 · emitted per: path per host (.git/config and .git/HEAD give two findings for one exposure)
- positive condition: the GET returns 200 with a non-empty body, and the path's signature regex (all compiled IGNORECASE, L42) matches anywhere in the body (L132-135).
- signal: status-code + body-marker
- proof attached: the transaction is available at L131 but not attached · {path, status, snippet[:160]} · verified=True (L154) · conf 0.9 · "path"
- C1: there is no soft-404 or SPA baseline, and several signatures match ordinary HTML. Reproduced against a Next.js-style login shell:

  | Path | Signature that matched | Result |
  |---|---|---|
  | `.env` | "secret", or any `x =` line | HIGH |
  | `config.php.bak` | "password" or "db_" | HIGH |
  | `.htaccess` | "require " | LOW |
  | `backup.tar` | "ustar" (inside "mustard") | MEDIUM |
  | `.svn/entries` | `svn\|dir\n` | (signature also loose) |

  The binary signatures (jks, p12, tar.gz) cannot survive text decoding, so they can only cause missed detections, never false positives. · guards: L132 only. The docstring (L4-6) claims the signatures prevent SPA false positives; that is not true for these paths.
- C2: verified=True with no response attached. "Git repository exposed" is claimed from HEAD alone.
- C4/C7: two findings for one .git exposure.
- other defects: none
- VERDICT: FP-PRONE — produces HIGH 7.5 findings on catch-all-200 sites.

### admin-interface-exposure — content_discovery.py:128
- site · LOW when a login form is seen, otherwise INFO (L130) · INFO_DISCLOSURE 5.3 (explicit) · CWE-200 · A05 · emitted per: path (up to 12)
- positive condition, for each of 27 paths, any of (L75-79):
  - a 401/403, when a random path did not get 401/403
  - a password `<input>` anywhere in the body, at any status
  - a 200 whose length differs by more than 20% from a random path's 200 (or the random path wasn't 200)
- signal: status-code + body-diff (length) + body-marker
- proof attached: no tx · {path, status, access, detail} · verified=True (L151) · conf 0.7, 0.4 or 0.5 by branch (L114-126) · "path"
- C1:
  - The password-field test bypasses the soft-404 baseline (L77). If the catch-all or 404 page shows a login form, every path is reported as "Administrative login interface exposed".
  - If the random path gets a 404 (Next.js not-found page), any 200 SPA shell, e.g. /dashboard, is reported as "reachable".
  - A Cloudflare WAF rule that returns 403 only for /wp-login.php or /phpmyadmin makes those paths "present", because the blanket-deny check uses one random path (L102).
  - guards: L92-109 (length only, one sample)
- C2: /login, /user/login and /auth/login are ordinary user logins but are labelled "Administrative".
- C4/C7: the "access restricted" branch says "locked down, not exposed" yet still carries CWE-200 and 5.3, and becomes a compliance gap.
- other defects: none
- VERDICT: FP-PRONE

### error-message-disclosure — info_disclosure.py:66
- passive · LOW · INFO_DISCLOSURE (stamped) · CWE-209 · A05 · emitted per: endpoint
- positive condition: `_ERROR_MARKERS` (L21-29, IGNORECASE) matches anywhere in the body.
- signal: body-marker
- proof attached: no tx · {markers}, no surrounding context · verified=True · conf 0.7 · "body"
- C1: `Warning:\s` and `Notice:\s` match ordinary prose (reproduced: "Warning: this cannot be undone"). The regex also matches inside JS bundles and RSC payloads. There is no status or content-type gate. · guards: none
- C2: the evidence shows the marker but not where it appeared.
- C4/C7: per page.
- other defects: none
- VERDICT: FP-PRONE

### path-disclosure — info_disclosure.py:104
- passive · LOW · INFO_DISCLOSURE · CWE-200 · A05 · emitted per: endpoint
- positive condition: `_UNIX_PATH` (L30-33) or `_WIN_PATH` (L34) matches anywhere in the body.
- signal: body-marker
- proof attached: no tx · {paths} · verified=True · conf 0.6 · "body"
- C1: the pattern has no left boundary, so URL paths like `href="/home/…"`, `/opt/` and `/etc/` match (reproduced). · guards: none
- C2: none
- C4/C7: per page.
- other defects: the Unix and Windows findings share a dedup key, so only the first is kept.
- VERDICT: FP-PRONE

### internal-ip-disclosure — info_disclosure.py:134
- passive · LOW · INFO_DISCLOSURE · CWE-200 · A05 · emitted per: endpoint
- positive condition: an RFC1918 address or 127.0.0.1 appears in the body (L35-40).
- signal: body-marker
- proof attached: no tx · {addresses} · verified=True · conf 0.6 · "body"
- C1: version strings match (reproduced: "10.15.7.2"). Only the body is checked, although the remediation also mentions headers. · guards: none
- C2: none
- C4/C7: per page.
- other defects: none
- VERDICT: FP-PRONE

### html-comment-disclosure — info_disclosure.py:191
- passive · INFO · INFO_DISCLOSURE 5.3 (stamped) · CWE-615 · A05 · emitted per: endpoint
- positive condition: an HTML comment contains a keyword from a broad list (debug, internal, deprecated, token, and others) (L166-171).
- signal: body-marker
- proof attached: no tx · {comments, count, verification} · verified=False · conf 0.5 · "body"
- C1: none found
- C2: none
- C4/C7: an INFO item weighted 5.3 and counted as a compliance gap.
- other defects: none
- VERDICT: SOUND, apart from the C4 weighting.

### sensitive-data-exposure — info_disclosure.py:422 (secrets) / :447 (PII)
- passive · severity: secrets HIGH, JWT MEDIUM, Google key inside a Firebase config LOW (L308-368); PII MEDIUM · cvss: REMOTE_FILE_READ 7.5; CLIENT_SCOPED_KEY 5.3 for the Firebase case; PII 7.5 (L450) · CWE-200 · A01:2021 Broken Access Control · emitted per: endpoint
- positive condition, any of:
  - a provider-prefixed key, PEM block or JWT regex matches anywhere in the body
  - 10 or more distinct email addresses (L371-378)
  - a brand-prefix + length + Luhn card number (L381-395)
- signal: body-marker
- proof attached: no tx · {secret_type, occurrences}; no masked excerpt and no location of the match · verified=True except the Firebase and card branches (L413, L393) · conf 0.85 for secrets, 0.6 for PII · "body"
- C1:
  - In an authenticated scan, the scanner's own session JWT rendered into the page is reported as "exposed".
  - A Supabase anon key (a JWT that is public by design) and Google Maps browser keys get HIGH 7.5. The code exempts Firebase keys for exactly this reason (L229-233) but not these.
  - The email regex matches image names such as `logo@2x.png`.
  - guards: Firebase context (L346, L353); ad-network ID filter (L276-284)
- C2:
  - The evidence never shows what matched.
  - An AKIA access-key ID on its own is not a credential, yet the remediation says "rotate immediately".
  - The bulk-email branch is marked verified=True although it is an inference.
- C4/C7: a key in the shared layout repeats on every page. A01 is assigned to a passive regex match.
- other defects: every branch shares one dedup key, so only one finding per page survives (reproduced: AWS key + JWT, and the JWT was dropped). A PII finding (0.6) always loses to any secret (0.85).
- VERDICT: FP-PRONE

### server-version-disclosure — info_disclosure.py:518
- passive · LOW · INFO_DISCLOSURE · CWE-200 · A05 · emitted per: endpoint
- positive condition: one of five banner headers contains `\d+\.\d+` (L483-491).
- signal: header
- proof attached: no tx · {headers}, plus cves when matched · verified=True · conf 0.85 · "header"
- C1: the banner belongs to whatever terminated the request (proxy or ingress); nothing attributes it.
- C2: none
- C4/C7: the same header on every page gives N findings.
- other defects: none
- VERDICT: SOUND, apart from the per-page multiplicity.

### phpinfo-disclosure — info_disclosure.py:583
- passive · MEDIUM · INFO_DISCLOSURE (stamped) · CWE-200 · A05 · emitted per: endpoint
- positive condition: "phpinfo()" or `class="phpinfo"` appears in the body (L574-577).
- signal: body-marker
- proof attached: no tx · {insecure_settings, directives_parsed} · verified=True · conf 0.9 · "body"
- C1: none found
- C2: none
- C4/C7: none
- other defects: none
- VERDICT: SOUND

### known-vulnerable-component — known_components.py:101
- passive · severity: the band of the worst CVE (_components.py:82-86) · cvss from `cvss_for_band` (_components.py:89-99): CRITICAL → FULL_COMPROMISE 9.8, HIGH → 7.5, MEDIUM → 5.3, LOW → 4.3 · CWE-1035 · A06 · emitted per: endpoint per component
- positive condition: a component version is found by header fingerprint (_components.py:35-50), by script or CDN-path regexes run over the whole body (L31-50), or by a generator meta tag, and the feed has matching CVEs (L88-91).
- signal: header / body-marker
- proof attached: no tx · product, version, cves, feed_version, verification · verified=False (L125) · conf 0.8 · "header" or "body"
- C1: the body regexes are not limited to `<script src>`, so a link that mentions `/jquery/1.8.3/` counts. The banner may belong to a proxy.
- C2: none (the version inference is labelled as such)
- C4/C7: a single `Server:` header produces N CRITICAL findings, one per page.
- other defects: the product is not part of the dedup key. Reproduced: a page with Apache 2.4.29, OpenSSL 1.0.2k and PHP 7.2.1 keeps only the Apache finding; the OpenSSL HIGH and PHP CRITICAL findings are silently dropped.
- VERDICT: FP-PRONE (multiplicity), and it silently drops real findings.

_components.py emits nothing itself. It is a helper shared with server-version-disclosure.

### sensitive-data-in-client-storage — client_side.py:98
- flow (browser) · severity: taken from the inner hit · cvss: REMOTE_FILE_READ 7.5 always (L72, L104) · CWE-922 · A04 · emitted per: endpoint (up to 30)
- positive condition: localStorage / sessionStorage values (dom_probe.py:79-102) are run through the sensitive-data-exposure matchers (L94-96).
- signal: body-marker (on storage values)
- proof attached: no tx · {storage_finding, note} · verified and confidence copied from the hit · "client-storage"
- C1:
  - Storage is per-origin, but it is re-read on each of up to 30 endpoints.
  - Entries written by third-party SDKs are attributed to the app.
  - It opens a fresh `new_context()` (dom_probe.py:84), so it never sees an authenticated session. That contradicts the docstring at L7, and means authenticated storage is never checked.
- C2: none
- C4/C7: up to 30 copies of one origin-wide entry. A LOW Firebase hit still gets the 7.5 vector.
- other defects: none
- VERDICT: FP-PRONE

### postmessage-no-origin-validation — client_side.py:154
- flow · MEDIUM · custom 6.1 · CWE-345 · A08 · emitted per: endpoint (up to 30)
- positive condition: `page.evaluate("window.postMessage(p,'*')")`, run inside the page itself, triggers an img-onerror sentinel (dom_probe.py:122-127).
- signal: inference (browser sentinel)
- proof attached: no tx · {note} · verified=True (L175) · conf 0.9 · "dom"
- C1: none found
- C2: the message is posted by the page's own window, so `event.origin` is the page's own origin, and a handler that correctly checks the origin still fires. The note "A cross-origin postMessage was acted on" describes a test that was never run. What was actually shown is that a same-origin message reaches an HTML sink.
- C4/C7: a handler in the shared layout fires on every page.
- other defects: none
- VERDICT: OVER-CLAIMS

### missing-sri-script / missing-sri-stylesheet — sri.py:86
- passive · LOW · WEAK_HARDENING · CWE-353 · A08 · emitted per: endpoint (two ids)
- positive condition: an HTML response, or one with no content-type (L45), has an external `<script src>` or `<link rel=stylesheet>` without an `integrity` attribute (L57-77).
- signal: body-marker
- proof attached: no tx · {resources_without_integrity, count} · verified=True · conf 0.9 · "body"
- C1:
  - Scripts from vendors that don't support SRI (Stripe.js, GTM, reCAPTCHA, Turnstile, Google Maps) are flagged with "add integrity" as the fix.
  - Scripts on a challenge page are attributed to the app.
  - Same-site subdomains count as third-party.
  - guards: none
- C2: none
- C4/C7: the same layout produces one finding per page.
- other defects: none
- VERDICT: FP-PRONE

### flash-content-present — flash_content.py:46
- passive · INFO · NO_IMPACT · CWE-16 · A06 · emitted per: endpoint
- positive condition: an embed, object or param tag references a `.swf` file (L24-29).
- signal: body-marker
- proof attached: no tx · {snippet, note} · verified=True · conf 0.9 · "body"
- C1: none found
- C2: none
- C4/C7: none
- other defects: none
- VERDICT: SOUND

### subdomain-takeover — subdomain_takeover.py:76
- site · HIGH · SUBDOMAIN_TAKEOVER 8.2 (stamped) · CWE-16 · A05 · emitted per: host
- positive condition: the root page body contains any fingerprint substring, at any status (L26-43, L69-71).
- signal: body-marker
- proof attached: transaction attached · verified=False · conf 0.7 · "body"
- C1: several fingerprints are everyday phrases: "Repository not found", "No such app", "project not found", "Help Center Closed", "Sorry, this page is no longer available." A live app, or its i18n payload, containing one of them produces a HIGH. · guards: none
- C2: the evidence states that "a DNS record still points at a resource that no longer exists" (L90-94), but no DNS lookup is made.
- C4/C7: none
- other defects: none
- VERDICT: FP-PRONE / OVER-CLAIMS

### web-cache-poisoning — cache_poisoning.py:117
- site · HIGH · REQUEST_DESYNC 7.5 (stamped) · CWE-16 · A05 · emitted per: endpoint (up to 6; `param` is the header that reflected)
- positive condition: the marker is reflected in the body or in any response header (L88-94), and the response looks cacheable (L97-111).
- signal: body-marker / header
- proof attached: transaction attached · verified=False · conf 0.7 · "header"
- C1:
  - Cacheability is read from the origin's Cache-Control. A CDN header saying the response is not cached (`cf-cache-status: DYNAMIC` or `BYPASS`) is not treated as a negative; Cloudflare doesn't cache HTML by default.
  - `Vary` is ignored.
  - An `Age` header alone is accepted as proof of caching.
  - guards: no-store / private (L100)
- C2: none
- C4/C7: one reflecting middleware produces up to 6 findings.
- other defects: the probe uses a constant marker with no cache-buster. If the site really is vulnerable, the poisoned response would be served to real users.
- VERDICT: FP-PRONE

### tls-untrusted-certificate — api/state.py:2297
- out-of-registry · LOW · WEAK_TRANSPORT 7.4 · CWE-295 · A02 · emitted per: scan
- positive condition: a GET with certificate verification on raises an exception whose text contains "certificate", "ssl" or "verify" (L2276-2293). If no specific reason matches, the reason becomes "could not be validated against a trusted CA".
- signal: TLS
- proof attached: no tx · {reason, url} · verified False · conf 0.95 · "transport"
- C1:
  - Python doesn't fetch missing intermediate certificates, so a chain that browsers accept is reported as issued by an untrusted authority.
  - Any SSL-level error (unexpected EOF, a handshake alert) falls into the generic "could not be validated" reason.
  - Problems with the scanner host's own trust store are attributed to the target.
  - guards: none
- C2: none
- C4/C7: none
- other defects: none
- VERDICT: FP-PRONE

### tls-configuration — api/state.py:2502
- out-of-registry · severity: HIGH if SSLv3 is accepted, otherwise MEDIUM; a weak cipher is MEDIUM (tls_probe.py:63-82) · cvss: WEAK_TRANSPORT 7.4 for SSLv3 or a weak cipher, DEPRECATED_TLS 4.8 for TLS 1.0/1.1 (state.py:2511). At HEAD: HIGH and WEAK_TRANSPORT for any weak protocol · CWE-327 · A02 · emitted per: scan (seed host:port)
- positive condition: a handshake pinned to SSLv3, TLS 1.0 or TLS 1.1 completes (tls_probe.py:116-151), or the default handshake negotiates a weak cipher (L75).
- signal: TLS
- proof attached: no tx · {weakness, detail, negotiated_protocol, negotiated_cipher, weak_protocols} · verified False · conf 0.9 · "transport"
- C1:
  - The probe connects to whatever DNS returns. Behind Cloudflare that is the edge, whose default minimum TLS version is 1.0.
  - The title "Deprecated TLS/SSL protocol supported" and the target `https://host/` attribute the result to the application.
  - The evidence doesn't identify the edge: no certificate issuer, no IP owner, and the cf-ray detection in scanner/stack.py:125 isn't used.
  - The working-tree remediation now mentions the CDN (L2527-2529), but the title, target and evidence are unchanged.
  - The origin's own TLS configuration is never tested.
  - guards: none
- C2: none
- C4/C7: none
- other defects: a weak cipher is rated MEDIUM but scored 7.4.
- VERDICT: FP-PRONE (attribution) — the handshake result is real, but it describes the edge, not the app.

### http-request-smuggling — api/state.py:2561
- out-of-registry, only with destructive checks enabled · HIGH · REQUEST_DESYNC 7.5 · CWE-444 · A05 · emitted per: scan
- positive condition: a single CL.TE or TE.CL probe times out (taking longer than the baseline), or is at least 5 s slower than the baseline (smuggling.py:66-119).
- signal: inference (timing)
- proof attached: no tx · {technique, signal, note} · verified False · conf 0.6 · "transport" (the report says "a TLS handshake", which is wrong)
- C1: the probe goes to the CDN edge over HTTP/1.1. A compliant front-end that honours Transfer-Encoding simply waits for the rest of the incomplete chunk (`1\r\nA\r\nX`) and so hangs, with no desync involved. There is one sample, no repeat, and no well-formed POST as a control. · guards: none
- C2: none
- C4/C7: none
- other defects: none
- VERDICT: FP-PRONE

### email-spf-missing / email-spf-weak / email-dmarc-missing / email-dmarc-weak — api/state.py:2604 (classifier: recon/email_security.py:40-101)
- out-of-registry · LOW · REDIRECT_PHISHING 6.1 · CWE-16 · A05 · emitted per: scan (apex domain of the seed)
- positive condition:
  - email-spf-missing: no `v=spf1` record
  - email-spf-weak: SPF has "+all", or has neither "-all" nor "~all"
  - email-dmarc-missing: no DMARC record
  - email-dmarc-weak: DMARC has `p=none` or no `p=` at all
- signal: DNS
- proof attached: no tx · {weakness, detail, record} · verified False · conf 0.9 · "dns"
- C1:
  - `_resolve_txt` returns an empty list on any failure, including a timeout, SERVFAIL or blocked DNS egress (L123-124). That is then read as "record missing", at confidence 0.9.
  - The lifetime is set on a Resolver object that is never used (L119-122).
  - A `v=spf1 redirect=…` record is flagged as weak.
  - guards: none
- C2: none
- C4/C7: this is the organisation's mail-domain hygiene, scored 6.1 against the web target and repeated in every scan of every subdomain.
- other defects: none
- VERDICT: FP-PRONE

### cloud-storage-exposure — api/state.py:2643 (recon/cloud_storage.py:74-124)
- out-of-registry · HIGH if listable, otherwise INFO · REMOTE_FILE_READ 7.5 / INFO_DISCLOSURE 5.3 · CWE-16 · A05 · emitted per: bucket (up to 12 names × 3 providers)
- positive condition: listing XML on a 200 response, or AccessDenied (or similar) on a 401/403, for bucket names built from the organisation label plus suffixes.
- signal: status-code + body-marker
- proof attached: no tx · {provider, bucket, status, detail} · verified False · conf 0.9 or 0.5 · "cloud"
- C1: bucket names are a global namespace and ownership is never established, so someone else's bucket can be reported as HIGH 7.5 against this target. · guards: none
- C2: none
- C4/C7: "bucket exists, access-controlled" still carries 5.3.
- other defects: none
- VERDICT: OVER-CLAIMS (attribution)

### websocket-cleartext — api/state.py:2680
- out-of-registry · MEDIUM · WEAK_TRANSPORT 7.4 · CWE-319 · A02 · emitted per: ws URL
- positive condition: the crawler saw a ws:// URL on an authorized host (dynamic.py:315-321).
- signal: inference (URL scheme)
- proof attached: no tx · {url, detail} · verified False · conf 0.95 · "websocket"
- C1: none found · guards: in-scope host filter (dynamic.py:318)
- C2: none
- C4/C7: none
- other defects: none
- VERDICT: SOUND

### websocket-no-origin-validation — api/state.py:2708
- out-of-registry · HIGH · CORS_MISCONFIG 7.4 · CWE-346 · A05 · emitted per: ws URL (up to 5)
- positive condition: a WebSocket handshake with a foreign Origin completes (websocket.py:50-74).
- signal: inference (handshake)
- proof attached: no tx · {url, note} · verified False · conf 0.8 · "websocket"
- C1: none found
- C2: the handshake sends no cookies, and nothing checks whether the socket is cookie-authenticated or returns any data. The claim that any site can open an authenticated socket was not tested.
- C4/C7: none
- other defects: the docstring says a connection error returns None, but the code returns False (L68-69).
- VERDICT: OVER-CLAIMS

### auth-coverage-differential — api/state.py:2781
- out-of-registry · INFO · INFO_DISCLOSURE 5.3 · CWE-200 · A01:2021 Broken Access Control · emitted per: scan
- positive condition: the scan is authenticated, and an anonymous GET of at least one of the first 15 endpoints returns 401/403, a 3xx to a "login" URL, or a page with a password field (L2763-2768).
- signal: coverage
- proof attached: no tx · counts and a sample · verified False · conf 0.9 · "coverage"
- C1: a WAF 403 to the anonymous client counts as "requires authentication". SPA shells count as "reachable unauthenticated". · guards: none
- C2: none
- C4/C7: its own remediation says "This is a coverage note, not a vulnerability" (L2802). It still carries CWE-200, A01 and 5.3, and becomes an A01 compliance gap (compliance/model.py:158-161).
- other defects: none
- VERDICT: WRONG (classification)

### exposed-service — recon/findings.py:64
- recon (/recon/scan) · severity from a port table (L21-36) · cvss: none (scores 0.0) · CWE-668 · A05 · emitted per: host:port
- positive condition: the port number is in the table and the port is open. The service that nmap actually identified is never compared.
- signal: TCP
- proof attached: no tx · {host, port, service, banner, detected_by} · verified False · conf 0.9 · "network"
- C1:
  - An accept-everything front end (a SYN proxy or tarpit; nmap reports "tcpwrapped") becomes "MySQL database exposed".
  - Behind a CDN, the scan reaches the edge, not the origin.
  - A self-hosted scanner inside the client network reports internal services as "exposed".
  - guards: none
- C2: the product name in the title comes only from the port number.
- C4/C7: none
- other defects: none
- VERDICT: FP-PRONE

### network-vulnerable-service — recon/findings.py:111
- recon · severity: the worst matching CVE · cvss: none · CWE-1035 · A06 · emitted per: host:port
- positive condition: nmap's product and version match the CVE feed.
- signal: TCP banner
- proof attached: no tx · {host, port, product, version, cve_count, critical_and_high, note} · verified False · conf 0.75 · "network"
- C1: minor (edge vs origin)
- C2: none (the backport caveat is stated)
- C4/C7: none
- other defects: the evidence has no full `cves` list, only critical/high IDs (up to 20).
- VERDICT: SOUND

### mobile-aws-access-key / mobile-google-api-key / mobile-private-key / mobile-slack-token / mobile-firebase-db — mobile/static.py:110
- static APK · severity per rule (L46-58): aws, private-key and slack HIGH; google MEDIUM; firebase-db LOW · cvss: none · CWE-798 · A02 · emitted per: distinct secret
- positive condition: a regex matches a printable ASCII run in any APK entry.
- signal: body-marker (static strings)
- proof attached: no tx · {entry, secret_preview, masvs} · verified False · conf 0.85 · "mobile"
- C1: every Firebase Android app ships a Google (AIza) API key, so mobile-google-api-key fires as MEDIUM with "rotate immediately". That contradicts the web check's own Firebase reasoning (info_disclosure.py:229-233).
- C2: mobile-firebase-db reports a database URL as a hardcoded secret. An AKIA access-key ID on its own is not a credential.
- C4/C7: none
- other defects: none
- VERDICT: FP-PRONE for google-api-key and firebase-db; SOUND for the rest.

### mobile-cleartext-traffic — mobile/static.py:134
- static · LOW · none · CWE-319 · A02 · emitted per: APK
- positive condition: any `http://` host string outside a short localhost / private-range list (L60).
- signal: body-marker (static strings)
- proof attached: no tx · {sample_hosts, host_count, masvs} · verified False · conf 0.8 · "mobile"
- C1: schemas.android.com, w3.org and XMP namespace URIs all match (reproduced), so it fires on essentially every APK.
- C2: none
- C4/C7: none
- other defects: none
- VERDICT: WRONG

### mobile-backend-endpoints — mobile/static.py:164
- static · INFO · none · CWE-200 · A05 · emitted per: APK
- positive condition: endpoints were extracted from the app.
- signal: inference (inventory)
- proof attached: no tx · endpoint lists · verified False · conf 0.9 · "mobile"
- C1: none found
- C2: none
- C4/C7: an inventory note carrying CWE-200, so it becomes a compliance gap.
- other defects: none
- VERDICT: Mis-classified (it is a coverage note).

### mobile-debuggable — mobile/static.py:198
- static · HIGH · none · CWE-489 · A05 · emitted per: APK
- positive condition: the manifest has `debuggable="true"`.
- signal: manifest attribute
- proof attached: no tx · {masvs, detail} · verified False · conf 0.9 · "mobile"
- C1: none found
- C2: none
- C4/C7: none
- other defects: none
- VERDICT: SOUND

### mobile-allow-backup — mobile/static.py:206
- static · MEDIUM · none · CWE-530 · A05 · emitted per: APK
- positive condition: the manifest has `allowBackup="true"`.
- signal: manifest attribute
- proof attached: no tx · {masvs, detail} · verified False · conf 0.9 · "mobile"
- C1: none found
- C2: it claims data can be extracted via adb, which doesn't apply to apps targeting API 31+. An app that omits the attribute (where the default is true) is not flagged.
- C4/C7: none
- other defects: none
- VERDICT: SOUND (mild over-claim)

### mobile-cleartext-config — mobile/static.py:215
- static · MEDIUM · none · CWE-319 · A05 · emitted per: APK
- positive condition: the manifest has `usesCleartextTraffic="true"`.
- signal: manifest attribute
- proof attached: no tx · {masvs, detail} · verified False · conf 0.9 · "mobile"
- C1: none found
- C2: none
- C4/C7: none
- other defects: none
- VERDICT: SOUND

### mobile-exported-component — mobile/static.py:228
- static · MEDIUM · none · CWE-926 · A05 · emitted per: APK
- positive condition: any component has `exported="true"` and no permission.
- signal: manifest attribute
- proof attached: no tx · {masvs, components, detail} · verified False · conf 0.9 · "mobile"
- C1: the launcher activity and deep-link activities must be exported, so this fires on essentially every app.
- C2: none
- C4/C7: none
- other defects: none
- VERDICT: FP-PRONE

### mobile-dangerous-permissions — mobile/static.py:242
- static · INFO · none · CWE-250 · A05 · emitted per: APK
- positive condition: the app requests a permission from the dangerous list.
- signal: manifest attribute
- proof attached: no tx · {masvs, permissions} · verified False · conf 0.9 · "mobile"
- C1: none found
- C2: none
- C4/C7: an inventory note, so it becomes a compliance gap.
- other defects: none
- VERDICT: Mis-classified

### mobile-weak-crypto — mobile/static.py:253
- static · MEDIUM · none · CWE-327 · A02 · emitted per: APK
- positive condition: DES, RC4, ECB, MD5 or SHA1PRNG tokens appear in any string (L61).
- signal: body-marker (static strings)
- proof attached: no tx · {primitives, masvs} · verified False · conf 0.6 · "mobile"
- C1: "MD5" appears in nearly every APK's bundled libraries (for cache keys), and that is attributed to the app's own cryptography.
- C2: none
- C4/C7: none
- other defects: none
- VERDICT: FP-PRONE

---

## (a) Top 10 problems, ranked

1. **sensitive-file-exposure gives HIGH 7.5 on SPA / catch-all sites.** The IGNORECASE signatures match ordinary HTML (reproduced): `.env` matches "secret" or any `x =` line, `config.php.bak` matches "password" or "db_", `.htaccess` matches "require ", and `backup.tar` matches "ustar". There is no soft-404 baseline (sensitive_files.py:42-102, 132-135).
2. **Site-wide conditions are reported once per page, with no aggregation.**
   - security-headers, insecure-cookie, both legacy-header ids, csp-*, missing-sri-*, server-version-disclosure and sensitive-data-exposure all repeat on every page.
   - known-vulnerable-component turns one Server header into N CRITICAL findings.
   - client-storage and postMessage repeat up to 30 times, CORS up to 8, cache poisoning up to 6.
3. **tls-configuration reports the CDN edge's TLS as the application's.** The title, target and evidence are unchanged (state.py:2502-2519); only the remediation text was edited. Severity is Medium in the working tree and High at HEAD.
4. **Coverage and informational notes carry vulnerability weight.** auth-coverage-differential has CWE-200, A01 and 5.3. security-txt-missing, robots-disclosure, admin "access restricted", cloud bucket "present", mobile-backend-endpoints and html-comment-disclosure (INFO) all become compliance gaps.
5. **missing-x-xss-protection and missing-feature-policy report correct configuration.** Both are verified=True, emitted per page, and counted as CWE-693 compliance gaps. missing-feature-policy also duplicates a security-headers item.
6. **content-discovery's password-field test skips the soft-404 baseline** (content_discovery.py:77). It also labels /login as "Administrative" and counts a WAF 403 on a single path as "present".
7. **http-request-smuggling is one timing sample against the edge.** A compliant front end waiting for the rest of an incomplete chunked body becomes a HIGH 7.5.
8. **postmessage-no-origin-validation claims a cross-origin test it never ran.** The message is posted from the page's own window (dom_probe.py:125-127).
9. **The dedup key drops distinct findings.** Lost silently: extra components on the same page (e.g. a PHP CRITICAL behind an Apache finding), extra secrets and PII, mixed content when a plaintext form exists, and Windows paths when Unix paths are found.
10. **Findings are attributed to things that are not the target, or rest on broken logic.**
    - Cloud buckets are matched by name in a global namespace and reported as HIGH 7.5.
    - Email checks treat a DNS failure as "record missing".
    - access-by-ip is tautological.
    - secret-in-url's query branch never runs, because the passive pass strips the query string.

## (b) Defects shared across many checks

- **Nothing checks per response whether the app actually produced it.**
  - `detect_challenge` (scanner/crawler/page_signals.py:59) is applied only to the seed page (crawler.py:277, state.py:3239).
  - `_edge_generated` exists only inside malformed_input.py:72.
  - The passive pass and every site check therefore score 3xx, 404, 5xx, CDN 52x and WAF pages as application behaviour (orchestrator.py:425-432, transport.py:73-75).
- **There is no shared soft-404 / SPA-shell baseline for "does this path exist" checks.**
  - content_discovery has its own, but it compares length only, uses one sample, and the password-field test bypasses it.
  - sensitive_files, the server_config probes and subdomain_takeover rely only on a 200 status plus substrings.
  - `looks_like_spa` exists but no check uses it.
- **There is no site-level aggregation, and the dedup key is wrong in both directions.**
  - The key includes target_url (engine.py:162-172), so one host-wide policy becomes N findings.
  - It omits the title and product, so a check that emits several distinct findings for the same URL collapses them into one.
- **verified=True without attaching the proving response.**
  - Most passive and site checks never attach the transaction they already hold (sensitive_files:131, content_discovery:72, cors:72, host_validation:66, and every passive check).
  - At HEAD, html_report labelled all of these "confirmed out-of-band".
  - The working tree picks the wording by `location`, and some mappings are still wrong: "transport" is rendered as "a TLS handshake" for insecure-transport, access-by-ip and smuggling, and "header" is wrong for dns-rebinding.
  - INFO notes marked verified=True inflate the "% verified" figure.
- **The class-level CVSS stamp ignores the severity branch** (orchestrator.py:380-393). Examples: CORS LOW gets 7.4, INFO items get 5.3, a LOW client-storage hit gets 7.5, and a MEDIUM weak cipher gets 7.4.
- **Compliance treats any finding with a mapped CWE as a gap**, regardless of severity or whether it is a vulnerability at all (compliance/model.py:158-161, mappings.py:139-148).
- **Body regexes don't know about HTML context.** They match JS bundles, RSC payloads, hrefs and prose. This affects error markers, paths, internal IPs, mixed content, bulk email, sensitive-file and takeover signatures, and script-version fingerprints.
- **Edge and origin are never separated.** The TLS, smuggling, port, banner and cache checks all measure whatever IP DNS returns. None of them uses the stack detector, which already recognises cf-ray (scanner/stack.py:125), to say "observed at the CDN edge".
