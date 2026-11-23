# NovaScan precision suite

Real applications, built correctly on their frameworks' own defaults, scanned with
every check. Nothing in them is vulnerable on purpose, so **any finding at Medium or
above is a false positive**, and the suite fails.

```bash
python -m precision                 # build, start, scan every app, write RESULTS.md
python -m precision --app laravel   # one app
python -m precision --no-start      # the apps are already running
```

Results: [RESULTS.md](RESULTS.md).

## Why it exists

`benchmark/` measures 9 of NovaScan's 69 checks against hand-written endpoints, and
reports 100% precision. In five reviews by site owners (2026-11), 93 of 150 findings
were false, and every one came from the 60 checks nothing measured — found by the
owners, not by us. The shapes that fooled the scanner were framework behaviour: a
Laravel sign-out form with its CSRF token, FastAPI's 422 that echoes the input, a
Next.js page that echoes its URL, a per-session CSRF token, a date cast that crashes on
punctuation. The only way to meet those before an owner does is to scan the frameworks.

## The apps

| App | Port | Stack | What it brings |
|---|--:|---|---|
| `fastapi` | 27320 | FastAPI 0.115, Starlette sessions, Jinja2 | 422 validation errors that echo the input; a `/` that redirects |
| `django` | 27321 | Django 5.1, contrib.auth, CSRF middleware | `csrfmiddlewaretoken`, `csrftoken` cookie, POST sign-out, form errors |
| `laravel` | 27322 | Laravel 13 + Breeze (Blade) | POST `/logout` in every layout, `XSRF-TOKEN`, database sessions, 422 JSON |
| `nextjs` | 27323 | Next.js 15 App Router + Auth.js v5 | server-action forms, `_rsc`, the Auth.js JWE cookie, middleware redirects |
| `express` | 27324 | Express 4, express-session, helmet, EJS | `connect.sid`, a hand-rolled per-session token (csurf is deprecated), body-size errors |
| `rails` | 27325 | Rails 8.1, the built-in authentication generator | sign-out as `DELETE /session` via `button_to`, `authenticity_token`, any-Host default |
| `wordpress` | 27326 | WordPress 7.1, official image + MariaDB + WP-CLI | `wp-login.php` and its test cookie, a profile page with a password form, comment forms |

Each app but WordPress has two users (`alice`, `bob` — passwords in `run.py`) who each
own half of 60 orders, a list page with search and date filters, detail and edit pages,
a search page, and a JSON endpoint; another user's order is a 404. WordPress is a stock
install: two subscribers, an editor's posts with comments open, pretty permalinks.

## How a scan is judged

1. **Coverage first.** The scan must sign in, keep its session, and reach a minimum
   number of pages and inputs. A scan that got nowhere fails the suite instead of
   passing as clean — the first FastAPI scan crawled one page (its `/` redirects) and
   reported a complete, clean scan; that was a crawler bug, now fixed.
2. **No Medium or above.** Each one is a false positive to fix as a class.
3. **Known-true findings** (`App.known_true`): a check id that a stock install genuinely
   has at Medium or above, with its reason, is listed rather than failed on. Every entry
   must be verified by hand against the stock install; the list is empty today.
4. **Lows and notes are listed for review.** Default installs have real hardening gaps
   (plain http, a version banner). A Low a review shows false is fixed the same way.

## Adding an app

Build it from the framework's official starter and its documented auth, add the same
orders area in the framework's idiomatic style, give it a port in the 2732x block in
`docker-compose.yml`, and an `App` entry in `run.py`. Do not add anything vulnerable:
true-positive detection belongs in `benchmark/`.
