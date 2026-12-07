# NovaScan precision suite

Every app here is built correctly on its framework's defaults; any finding at Medium or above is a false positive. A scan must also sign in and reach the app, or its clean result means nothing.

_Generated 2026-12-06._

| App | Framework | Pages | Inputs | Medium+ | Low/info | Result |
|---|---|--:|--:|--:|--:|---|
| fastapi | FastAPI 0.115 (Starlette sessions, Jinja2) | 11 | 55 | 0 | 7 | pass |
| django | Django 5.1 (contrib.auth, CSRF middleware) | 10 | 47 | 0 | 6 | pass |
| laravel | Laravel 13 + Breeze (Blade) | 11 | 66 | 0 | 9 | pass |
| nextjs | Next.js 15 App Router + Auth.js v5 | 11 | 51 | 0 | 12 | pass |
| express | Express 4 (express-session, helmet, EJS) | 11 | 40 | 0 | 6 | pass |
| rails | Rails 8 (the built-in authentication generator) | 11 | 49 | 0 | 6 | pass |
| wordpress | WordPress 7.1 (official image, stock install) | 60 | 45 | 0 | 20 | pass |

## fastapi
- No false finding at Medium or above.
- low: `insecure-cookie` — Cookie 'session' set without Secure
- low: `insecure-transport` — Access using insecure protocol
- low: `api-docs-exposure` — Exposed API specification
- low: `api-docs-exposure` — Exposed API documentation UI
- low: `persistent-session-cookie` — Session identifier persists beyond the browser session
- info: `auth-coverage-differential` — Authenticated scan reached surface an unauthenticated scan cannot
- info: `security-txt-missing` — security.txt not published

## django
- No false finding at Medium or above.
- low: `security-headers` — Missing or weak security header: Content-Security-Policy
- low: `security-headers` — Missing or weak security header: Permissions-Policy
- low: `insecure-cookie` — Cookie 'csrftoken' set without Secure
- low: `insecure-transport` — Access using insecure protocol
- info: `auth-coverage-differential` — Authenticated scan reached surface an unauthenticated scan cannot
- info: `security-txt-missing` — security.txt not published

## laravel
- No false finding at Medium or above.
- low: `security-headers` — Missing or weak security header: Referrer-Policy
- low: `insecure-cookie` — Cookie 'XSRF-TOKEN' set without Secure
- low: `insecure-cookie` — Cookie 'laravel-session' set without Secure
- low: `security-headers` — Missing or weak security header: Content-Security-Policy
- low: `security-headers` — Missing or weak security header: Permissions-Policy
- low: `insecure-transport` — Access using insecure protocol
- low: `persistent-session-cookie` — Session identifier persists beyond the browser session
- info: `auth-coverage-differential` — Authenticated scan reached surface an unauthenticated scan cannot
- info: `security-txt-missing` — security.txt not published

## nextjs
- No false finding at Medium or above.
- low: `security-headers` — Missing or weak security header: X-Content-Type-Options: nosniff
- low: `security-headers` — Missing or weak security header: Referrer-Policy
- low: `security-headers` — Missing or weak security header: Content-Security-Policy
- low: `security-headers` — Missing or weak security header: X-Frame-Options / CSP frame-ancestors
- low: `security-headers` — Missing or weak security header: Permissions-Policy
- low: `insecure-cookie` — Cookie 'authjs.session-token' set without Secure
- low: `insecure-transport` — Access using insecure protocol
- low: `persistent-session-cookie` — Session identifier persists beyond the browser session
- low: `http-parameter-pollution` — HTTP Parameter Pollution — duplicate parameter is not canonicalised
- info: `auth-coverage-differential` — Authenticated scan reached surface an unauthenticated scan cannot
- info: `server-version-disclosure` — Technology disclosed in response headers
- info: `security-txt-missing` — security.txt not published

## express
- No false finding at Medium or above.
- low: `security-headers` — Missing or weak security header: Permissions-Policy
- low: `csp-unsafe-inline` — Content Security Policy allows inline styles ('unsafe-inline')
- low: `csp-arbitrary-source` — Content Security Policy lets styles load from any origin
- low: `insecure-transport` — Access using insecure protocol
- info: `auth-coverage-differential` — Authenticated scan reached surface an unauthenticated scan cannot
- info: `security-txt-missing` — security.txt not published

## rails
- No false finding at Medium or above.
- low: `security-headers` — Missing or weak security header: Content-Security-Policy
- low: `security-headers` — Missing or weak security header: Permissions-Policy
- low: `insecure-cookie` — Cookie '_app_session' set without Secure
- low: `insecure-transport` — Access using insecure protocol
- low: `dns-rebinding` — DNS rebinding
- info: `security-txt-missing` — security.txt not published

## wordpress
- No false finding at Medium or above.
- low: `security-headers` — Missing or weak security header: Content-Security-Policy
- low: `security-headers` — Missing or weak security header: X-Content-Type-Options: nosniff
- low: `security-headers` — Missing or weak security header: X-Frame-Options / CSP frame-ancestors
- low: `security-headers` — Missing or weak security header: Referrer-Policy
- low: `security-headers` — Missing or weak security header: Permissions-Policy
- low: `insecure-cookie` — Cookie 'wp-settings-2' set without Secure, HttpOnly, SameSite
- low: `insecure-cookie` — Cookie 'wp-settings-time-2' set without Secure, HttpOnly, SameSite
- low: `insecure-cookie` — Cookie 'wordpress_test_cookie' set without Secure, SameSite
- low: `insecure-transport` — Access using insecure protocol
- low: `server-version-disclosure` — Server version disclosure
- low: `admin-interface-exposure` — Administrative login interface exposed
- low: `internal-ip-disclosure` — IP address disclosure
- low: `internal-ip-disclosure` — IP address disclosure
- low: `missing-csrf-token` — Form submits state-changing request without an anti-CSRF token
- low: `missing-csrf-token` — Form submits state-changing request without an anti-CSRF token
- low: `missing-csrf-token` — Form submits state-changing request without an anti-CSRF token
- info: `robots-disclosure` — robots.txt discloses paths
- info: `auth-coverage-differential` — Authenticated scan reached surface an unauthenticated scan cannot
- info: `security-txt-missing` — security.txt not published
- info: `admin-interface-exposure` — Administrative path reachable
