# NovaScan — How to Run a Scan

A plain-English guide to every option on the **New Scan** page. No technical
background needed. Read top to bottom, or jump to **Quick Recipes** at the end.

---

## Before you start: the one rule

**Only scan systems you own, or have written permission to test.**

A scan sends real traffic — and with "Active" turned on, real attack probes — at
the target. Doing that to someone else's website is illegal in most countries, no
matter what the form says. Your own apps, your company's servers, a client who has
signed off in writing: fine. Anything else: no.

That is what the **"I confirm I am authorized"** checkbox is for. Only tick it when
it is actually true.

---

## The form, box by box

### 1. Target URL
The web address you want to scan.

- Example: `https://app.mycompany.com`
- To scan a specific area, point at it directly: `https://app.mycompany.com/admin`
- Include `https://` (or `http://`) at the front.

### 2. Crawl depth
How many "clicks deep" the scanner follows links from the starting page.

- **1** = only the starting page and the pages it links to directly.
- **10** (the default) = follows links up to 10 levels deep — a thorough sweep.
- Higher = more coverage, but slower. For a quick demo, 2–3 is plenty.

### 3. Max pages
A safety cap on how many pages to visit in total.

- Default **50**. The scan stops once it has seen this many pages.
- Raise it for large sites; lower it for a fast demo.

### 4. Checks — "Active (send payloads)"
This is the important one.

- **Ticked (Active):** the scanner sends real attack probes (for things like SQL
  injection and cross-site scripting) to find genuine vulnerabilities. This is a
  real security test — **only on systems you're authorized to test.**
- **Unticked (Passive):** the scanner only *looks* — it reads pages and headers but
  sends no attacks. Safer, gentler, but finds less. Good for a first, cautious look.

**For a real vulnerability demo on your own app: leave this ticked.**

### 5. Rendering — "JS / SPA (browser)"
Whether the scanner opens a real browser to view the site.

- Tick this for **modern apps** built with React, Angular, or Vue — the kind where
  the page is drawn by JavaScript after it loads (dashboards, single-page apps).
- Leave unticked for **older, simple websites** where the pages are plain HTML.
- Rule of thumb: **if the scan only finds 1 page on a modern app, tick this box.**

### 6. Authorized by
Your name or email — who is taking responsibility for this scan. It is recorded in
the report as a record of authorization.

### 7. "I confirm I am authorized to security-test this target"
You must tick this to start. See **the one rule** above.

---

## Authenticated scan (log in first)

Leave this **off** to scan only the public, logged-out part of a site.

Turn it **on** to scan pages that require a login (dashboards, admin panels, account
areas). When you turn it on, you pick **how** the scanner logs in — there are three
tabs. Pick the one that matches your app:

### Tab 1 — "Username & password"
For **traditional websites** with a normal login form (many PHP, WordPress, Laravel,
or .NET sites). You give it:

- **Login URL** — the page with the login form, e.g. `https://site.com/login`
- **Username** and **Password** — a real account's credentials
- **Username field name** / **Password field name** — the internal names of the two
  boxes. Usually `email` (or `username`) and `password`. If unsure, try those.

The scanner fills in the form and logs in like a person would.

### Tab 2 — "Session cookie (OTP / 2FA / SSO)"
For sites you **can't log into automatically** — because they use a one-time code,
two-factor authentication, or a company single-sign-on. Also useful for apps that
keep you logged in with a cookie.

1. Log into the site yourself in your browser.
2. Open the browser's developer tools (press **F12**) → **Application** →
   **Cookies**.
3. Copy the session cookie and paste it as `name=value` (e.g. `session=abc123`).

The scanner reuses your already-logged-in session.

### Tab 3 — "API token (Bearer / JWT)"
For **modern apps** (React / Angular / Vue on a JSON API) that log in with a *token*
instead of a cookie.

1. Log into the app in your browser.
2. Press **F12** → **Application** → **Local Storage**.
3. Find the login token (often named `token` or `accessToken`) and copy its value.
4. Paste it into the **Token** box. Leave **Header name** as `Authorization`.

The word `Bearer` is added for you automatically.

> **Which tab do I pick?**
> - Old-style website → **Username & password**
> - Login uses a text-message code / 2FA / company SSO → **Session cookie**
> - Modern app / dashboard that uses a token → **API token**
> - Not sure? Try **Username & password** first; if it only finds 1 page, try the
>   others.

### Advanced (CSRF token, cookies, verification)
Optional extras, only needed for stubborn logins:

- **CSRF field name** — a hidden security field some login forms require.
- **Verify URL** — a page that only loads when logged in (e.g. a dashboard). The
  scanner opens it to *confirm* the login actually worked.
- **Success text** — a word that appears on that page only when logged in (e.g.
  `Logout` or your name). Helps confirm the session is valid.

Most demos don't need these.

---

## Start scan
Click it. The scan runs and opens a live results page. First runs on a big site can
take a few minutes.

---

## Reading the results

At the top you'll see four numbers:

| Number | What it means |
|---|---|
| **Findings** | How many issues were found |
| **Pages crawled** | How many pages the scanner actually visited |
| **Inputs tested** | How many form fields / parameters it probed |
| **Authenticated** | Whether it was logged in (Yes/No) |

Below that, findings are sorted by severity: **Critical → High → Medium → Low →
Info**. You can download the full report as **PDF**, **HTML**, **JSON**, or **SARIF**
using the buttons on the results page.

> **"Pages crawled: 1" on a modern app?** That means the scanner couldn't get past
> the front page — usually because it's a JavaScript app. Go back, tick
> **JS / SPA (browser)**, and if it's behind a login, set up the login tab too.

---

## Quick Recipes

### A. Quick look at a public website (safe, no login)
- Target URL: your site
- Active: **off** (passive) for a gentle first pass, or **on** for a real test
- JS / SPA: tick it if the site is a modern app
- Authorized by + confirm: fill in
- **Start scan**

### B. A classic login website (username + password)
- Target URL: the area behind login, e.g. `.../dashboard`
- Active: **on**
- Authenticated scan: **on** → **Username & password** tab
  - Login URL, your email + password, field names `email` / `password`
- Confirm → **Start scan**

### C. A modern app / dashboard (token login)
- Target URL: the app, e.g. `.../admin`
- Active: **on**, and tick **JS / SPA (browser)**
- Authenticated scan: **on** → **API token** tab
  - Paste the token from the browser's Local Storage
- Confirm → **Start scan**

---

*Reminder: authorized testing only. Keep credentials and tokens private — treat them
like passwords.*
