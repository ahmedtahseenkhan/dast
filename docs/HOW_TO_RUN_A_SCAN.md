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

### 2. Scan policy — which checks run
The **Scan policy** list chooses what the scan tests. Under it you see what the policy
covers and how many of the checks it runs.

- **Full scan** (the default) = every check: it explores the site, finds every input,
  and sends attack probes. Use it for a real assessment.
- **Light** = a quick, gentle pass: configuration, headers, exposed files and other
  things it can see without attacking. Good for production sites and frequent checks.
- **Focused** policies test one kind of weakness, so they finish sooner: **Injection**,
  **Cross-site scripting**, **SQL injection**, **Access control**, and
  **Authentication and session**.
- **Compliance** policies run exactly the checks that a framework's report asks about,
  for example **PCI DSS 4.0**, **OWASP Top 10**, **ISO/IEC 27001** or **CWE Top 25**.
- **Crawl only** maps the pages and inputs and tests nothing. Use it to confirm the
  scope and the login before a long scan.
- **Your own policies** appear under *Custom*. Make one on the **Scan policies** page:
  pick a policy, choose **Clone to edit**, tick the checks you want, and save. Under
  **Inputs to attack** you can also leave out kinds of input (cookies, headers, file
  uploads) or test fewer inputs per page. Leave them as they are to test everything.

A policy only narrows a scan. A check still needs its own prerequisite, such as the
destructive opt-in or a second account. The report names the policy and lists every
check it left out as not tested, so a clean result from a focused scan is never read
as a clean full scan.

### 3. Crawl depth
How many "clicks deep" the scanner follows links from the starting page.

- **1** = only the starting page and the pages it links to directly.
- **2** (the default) = one more level beyond that.
- Up to **10** for a thorough sweep. Higher = more coverage, but slower.

The scanner also reads the site's `sitemap.xml` and `robots.txt` and looks inside its
JavaScript for hidden API addresses, so it often finds pages that no link points to.

### 4. Max pages
A safety cap on how many pages to visit in total.

- Default **50**. The scan stops once it has seen this many pages.
- Raise it for large sites; lower it for a fast demo.
- Pages that are the same template with a different ID (like `/order/1`, `/order/2`,
  `/order/3`) only count twice, so a long list doesn't use up the whole budget.

### 5. Checks — "Active (send payloads)"
This is the important one.

- **Ticked (Active):** the scanner sends real attack probes (for things like SQL
  injection and cross-site scripting) to find genuine vulnerabilities. This is a
  real security test — **only on systems you're authorized to test.**
- **Unticked (Passive):** the scanner only *looks* — it reads pages and headers but
  sends no attacks. Safer, gentler, but finds less. Good for a first, cautious look.

**For a real vulnerability demo on your own app: leave this ticked.**

### 6. Rendering — "JS / SPA (browser)"
Whether the scanner opens a real browser to view the site.

- It is **ticked by default** whenever the server has a browser installed (the
  standard Docker setup does). Leave it ticked.
- It is needed for **modern apps** built with React, Angular, or Vue — the kind where
  the page is drawn by JavaScript after it loads. Without it, those apps look like a
  single empty page.
- You can untick it for **older, simple websites** made of plain HTML pages, to make
  the scan faster.
- If you see a note under the box saying there is no browser on the server, modern
  apps will only scan one page until someone installs it.

### 7. Speed and limits (optional)
How hard and how long the scan works. Leave a box blank to use the server's default,
which the box shows.

- **Tests at once** = how many tests run side by side. More is faster; it never changes
  what is tested. Choose **1** for a fragile production system.
- **Time limit** = the most minutes the testing may take. A scan that reaches it stops
  and its report lists what it did not get to.
- **Browser pages at once** and **Request budget** = the same idea for the browser
  checks and for the total number of requests.
- **Rate limit** = the most requests per second the scanner may send. Leave blank for
  the normal pace (10 per second). Lower it for fragile or production systems. The
  scanner also slows down on its own if the site starts refusing requests.

While a scan runs, its page shows about how long is left and the latest time it can
finish.

**Only scan within a time window** limits a scan to set days and hours, for example
weeknights 22:00 to 06:00 in your time zone. A scan started outside the window waits
for it to open. One still running when the window closes stops, and its report says
the window closed. With **Carry on in the next window** ticked, a follow-up scan tests
what it did not reach when the window next opens. You can also press **Continue** on
any stopped scan to test what it left.

### 8. Advanced (optional)
Open **Advanced** only when you need it:

- **Workspace** — which team the scan belongs to. Only people in that workspace (and
  admins) can see it. Hidden if your organization has no workspaces.
- **Exclude paths** — parts of the site never to touch, one per line, for example
  `/logout` or `/admin/delete`. These are remembered for that website, so later scans
  of it skip them too.

### 9. Authorized by
Your name or email — who is taking responsibility for this scan. It is recorded in
the report as a record of authorization.

### 10. "I confirm I am authorized to security-test this target"
You must tick this to start. See **the one rule** above.

> **"This host has not been verified"?** Your organization requires proof that you
> own a website before it can be scanned. Go to **Organization → Ownership
> verification**, add the DNS record or file it shows you, and click **Check now**.
> Then start the scan again.

---

## Scanning an API instead of a website

At the top of the form, choose **API** rather than **Web app** when the target is a
JSON/REST API. An API has almost nothing to crawl — there are no links between
endpoints — so instead of crawling, the scanner reads the API's own definition and
tests every endpoint and parameter it declares.

1. Set the **API base URL** (e.g. `https://api.example.com/v1`).
2. Upload the definition. Supported: **OpenAPI / Swagger** (JSON or YAML), a
   **Postman collection** (optionally with its environment file), a **HAR** capture
   exported from your browser, a **GraphQL schema**, a **SOAP WSDL**, **RAML** or
   **WADL**. The format is detected for you.
3. The **Endpoints** tab then lists everything the document declares. Tick the ones
   to test.
4. The **Authentication** tab shows what the document says its endpoints expect —
   an API key header, a bearer token, HTTP Basic, OAuth 2.0. Supply the matching
   credential in **Authenticated scan** below.

### Scanning a GraphQL API

GraphQL is one URL, so there is nothing to crawl: without the schema a scan tests a
single parameter on `POST /graphql` whatever is behind it. Give it either:

- an **introspection result** — the JSON your server returns to an introspection
  query, which is what you have when introspection is on; or
- your **SDL** — the `type Query { … }` schema from your repository, which is what you
  have when introspection is correctly turned off in production.

Every query and mutation becomes an endpoint you can tick, with its arguments as the
injectable inputs. **Mutations are treated as writes** and start unticked, exactly
like a `POST` on a REST API — the HTTP method cannot tell them apart, since a query
and a mutation are both a POST to the same URL.

One GraphQL-specific check runs: **unlimited query depth**. Where your schema has a
cycle — an author with books with an author — a short document can ask for an
enormous amount of work in one request, and a per-route rate limit never sees it
because every query goes to the same URL. The scanner asks for that cycle at two
depths and reports only if both are executed.

### Scanning a SOAP service

Give it the **WSDL**. SOAP is invisible to an ordinary scan — one URL, one method,
one content type, and the operation is buried inside an XML envelope — so without the
WSDL a scanner sees a single endpoint whatever the service does.

Each operation becomes an endpoint you can tick, and each field of its request message
becomes something the scanner can inject into. It builds a complete, valid SOAP
envelope for every probe and sends the `SOAPAction` header, which is how SOAP 1.1
services decide which operation you are calling.

**Every SOAP operation counts as a write** and starts unticked. SOAP has no verbs, so
nothing in the protocol says whether `ProcessRefund` reads or writes, and guessing
from the name would be wrong often enough to matter. Tick the ones you know are safe,
or run against an environment you can afford to change.

**RAML** and **WADL** work the same way as an OpenAPI document — resources, methods
and parameters — and are read from the document's nesting.

If your WSDL pulls its types from another URL (`<xsd:import schemaLocation="http…">`),
the scanner will say so: it does not fetch them, so those operations import with fewer
fields than they really have.

### Write methods are not selected for you

`POST`, `PUT`, `PATCH` and `DELETE` endpoints start **unticked**. Testing them means
really sending them: rows get created, records get changed, records get deleted.
Tick them only against an environment you can afford to modify — a staging or test
deployment, not production. The endpoint list tells you how many writes are selected
before you start.

### What an API scan does differently

Choosing **API** also changes which checks run. Checks that look for things only an
HTML page can have — a rendered DOM, a `<form>` and its CSRF token, `<script>` tags,
HTML comments — are skipped, because spending requests looking for a form that cannot
exist finds nothing. Everything that can reach a JSON endpoint still runs: SQL and
command injection, path traversal, access-control tests, JWT handling, mass
assignment, data exposure.

It also uses the definition to ask questions a crawl cannot. These checks run **only**
on an API scan, because each one needs the document to mean anything:

- **An endpoint documented as authenticated, served anonymously.** For each operation
  the document marks as requiring authentication, the scanner sends that operation's
  own request carrying no credentials at all — no token, no cookie, no API key. If it
  comes back with real data, twice, that is a high-severity finding. This is the most
  common serious API bug: one route registered outside the authenticated group. Write
  operations are only probed this way with destructive checks enabled, because
  confirming an unauthenticated `DELETE` means performing the delete.
- **An endpoint that returns a server error to a well-formed request.** A `500` when
  it was asked for exactly what its definition says it accepts. Worth fixing on its
  own, and worth knowing about: every later test of that endpoint hits the same broken
  handler, so a clean result for it means untested, not secure.
- **A read-only field that the server accepts.** If your document marks `id`,
  `created_at`, `owner_id` or `balance` as `readOnly`, those are properties your API
  says the server owns. The scanner sends them in a write and reports if they stick —
  a client setting its own account balance is the classic version. Needs destructive
  checks enabled, because confirming it means really creating the object.
- **Another version of the API still answering.** A scan of `/api/v2` also asks about
  `/api/v1`, `/api/v3` and prefixes like `/internal` and `/staging`. The old version
  is usually the one that missed the last authorization fix, and nothing links to it,
  so no crawl will ever find it.
- **A page size with no ceiling.** If `?limit=` is a number your server will honour
  however large it gets, one request returns the whole table — a database scan, and a
  quick way to pull an entire collection through an endpoint that looks paginated. The
  scanner asks for 5 000 rows and then 10 000: only if the response is still growing
  between the two is there no ceiling. An endpoint that clamps the page, and one whose
  table is simply small, both stop growing and are not reported.
- **Objects one user can read that belong to another** (BOLA). Path parameters —
  `/orders/{id}` — are the main place this happens. This needs the **Other accounts**
  card filled in: whether one user can reach another's data cannot be judged from a
  single identity, so without another account the check is skipped entirely.
- **Administrative routes a lower-privilege account can reach.** Operations your
  document tags `admin`, `internal` or `back-office` are treated as privileged even
  when their path looks ordinary. Needs another account marked "less privilege".

### Check the coverage table before trusting a clean result

After an API scan, the **Coverage** panel shows **API endpoints reached** — how many
of the declared endpoints the scan could actually test, and what each one answered.
Read it before you read the findings.

The reason is that an untested endpoint and a secure one produce the same empty
result. The scanner builds each request from the definition; if the API rejects that
request — because a field needs a format the document did not describe precisely, or
the base URL is one segment off — then every payload sent there afterwards is judged
by the API's *validator*, not its code. Nothing is found. The report looks clean.

Each endpoint is marked with what happened:

| | |
|---|---|
| **tested** | Reached. Findings — and the absence of findings — mean something. |
| **needs credentials** | Answered 401/403. Not tested; check the credentials. |
| **not found** | 404. Not deployed at this base URL, or the base URL is wrong. |
| **rejected** | Refused the request its own definition describes. The rejection message is shown, so you can see which field it disliked. |
| **server error** | Broke on its own documented request. Worth fixing, and results for it are unreliable. |
| **not baselined** | A write endpoint. Not sent, because confirming it would change real data — its inputs were still fuzzed if you selected it. |

If a lot of endpoints are **rejected**, the usual causes are a missing credential, a
base URL that needs a path prefix, or a field with a `pattern` the scanner cannot
generate. Add an `example` for that field to your OpenAPI document and re-run — the
scanner always prefers the document's own example over anything it would invent.

### If a scan finds nothing

Check the Authentication tab. An API that needs a credential you did not supply
answers `401` to everything, and a scan that was turned away at the door looks
identical to a clean one. The endpoint list shows which endpoints declare
authentication.

---

## Authenticated scan (log in first)

Leave this **off** to scan only the public, logged-out part of a site.

Turn it **on** to scan pages that require a login (dashboards, admin panels, account
areas). When you turn it on, you pick **how** the scanner logs in. Pick the tab that
matches your app:

### Tab 1 — "Username & password"
For **traditional websites** with a normal login form (many PHP, WordPress, Laravel,
or .NET sites). You give it:

- **Login URL** — the page with the login form, e.g. `https://site.com/login`
- **Username** and **Password** — a real account's credentials

That is normally all you need. The scanner opens the login page, reads the form, and
submits it exactly as a browser would: the form's own field names, its hidden CSRF
token and submit button, sent to the URL the form actually posts to (often a different
URL from the page itself — `login.jsp` may post to `doLogin`).

**Username field name / Password field name** are under *Field names* and are only an
override for the rare page the scanner can't read, such as a login form drawn entirely
by JavaScript. They are the `name=` attributes in the page's HTML, **not** the labels
on screen — a page showing "Username:" often names the box `uid`. A name that isn't
really on the form is ignored in favour of the one that is.

If a login does fail, the error names the fields it submitted and the URL it posted
to, so you can see what it tried.

#### "Log in with a real browser"
Tick this for **modern apps** — login pages built with React, Vue or Angular, or a
login that asks for your email first and your password on the next screen. It is
ticked for you when **JS / SPA (browser)** rendering is on.

The scanner then logs in the way a person does: it opens the login page in a real
browser, types into the fields it finds by their labels, presses **Sign in**, and
keeps **everything** the app saves — its cookies (including the secure "HttpOnly"
ones no script can read) and its browser storage. It then crawls from the page the
login landed on, so an app that keeps its login form at `/` is still crawled behind
the login.

- **Other fields on the login page** — anything besides username and password, as
  *label=value*, e.g. `Organization=acme`. Use the label exactly as it reads on screen.
- If the login fails, the error says what the page said ("Invalid credentials",
  "Organization is required").
- If the app asks for a **one-time code** after the password, the scanner stops and
  says so — use **Browser session** (next tab) instead, or a test account without MFA.

### Tab 2 — "Browser session (OTP / 2FA / SSO)"
For sites you **can't log into automatically** — a one-time code, two-factor
authentication, a company single-sign-on, or a CAPTCHA. **You** log in once, and the
scanner reuses that session.

**Easiest — record a session file:**

1. Run `dast-scan record-session https://your-app/login`. A browser window opens.
   (Without NovaScan installed: `npx playwright codegen --save-storage=session.json
   https://your-app/login` does the same.)
2. Log in as you normally would, including the code or SSO step.
3. When you can see the app, press **Enter** in the terminal. It saves `session.json`.
4. In the **Browser session** tab, choose that file under **Session file**.

**Or copy it from your own browser:**

1. Log into the site in your browser and press **F12**.
2. In **Console**, run
   `copy(JSON.stringify({localStorage: {...localStorage}, sessionStorage: {...sessionStorage}}))`
   and paste the result into the box.
3. In **Network**, click any request to the site, find **cookie** under *Request
   Headers*, and paste its value into **Session cookie header**. This holds the
   HttpOnly cookies the console cannot see.

Put a page that needs login in **Verify URL** (e.g. `.../dashboard`); the crawl starts
there too. A session file is a live login: keep it like a password, and record a new
one when it expires.

### Tab 3 — "API token (Bearer / JWT)"

There are two kinds here, and the difference matters for anything but a short scan.

**Fixed token.** You paste a token you already have. Choose where it rides — a
header (the usual), a query parameter (`?api_key=…`) or a cookie. It is sent on
every request exactly as given.

**Dynamic (fetched & refreshed).** You describe your API's *own* login endpoint and
the scanner mints tokens as it goes:

| Field | What it is |
|---|---|
| Auth service URL / Method / Request body | The call that issues a token, e.g. `POST /auth/login` with `{"username":"scanner","password":"…"}` |
| Token is in | Where to read it from the response: a JSON field (`data.access_token` — dots go deeper, `items.0.token` indexes a list), an XPath, a response header, or the whole body |
| Send it in | Where the token goes on every scan request: a header, a query parameter or a cookie, with an optional prefix like `Bearer ` |
| Re-fetch every | How often to mint a fresh one. Set it below your token's lifetime |

Use Dynamic whenever your tokens are short-lived. With a fixed token that expires
part-way through, every later request comes back `401`, the scan tests a logged-out
API for the rest of the run, and the result is indistinguishable from a clean one.
The scanner also re-fetches immediately if a request comes back `401`, so the
interval is belt-and-braces rather than the only protection.

On the command line this is one flag pointing at a JSON file, because the shape is
too wide for a readable command line:

```bash
dast-scan https://api.example.com --authorized-by you@corp \
  --dynamic-token ./novascan-token.json
```

```json
{
  "token_url": "https://api.example.com/auth/login",
  "method": "POST",
  "body": "{\"username\":\"scanner\",\"password\":\"s3cret\"}",
  "extract_kind": "json",
  "extract_expr": "data.access_token",
  "apply_location": "header",
  "apply_name": "Authorization",
  "apply_prefix": "Bearer ",
  "refresh_every_s": 1800
}
```

To find a fixed token by hand: log into the app in your browser, press **F12** →
**Application** → **Local Storage**, find the login token (often named `token` or
`accessToken`) and copy its value into the **Token** box, leaving the name as
`Authorization`. The word `Bearer` is added for you.

### Tab 4 — "HTTP Digest"
For sites that pop the browser's own username/password dialog
(`WWW-Authenticate: Digest`). Give the protected URL and the credentials.

### Tab 5 — "OAuth 2.0"
For APIs behind an identity provider. Give the token endpoint, client ID and secret,
and the grant (client credentials, password, or refresh token). The scanner fetches a
token and renews it when it expires. The identity provider is usually a different
host from the target; it is authorized automatically, restricted to the token
endpoint's own path.

### Tab 6 — "HTTP Basic"
Username and password sent on every request. The scanner does the encoding, so there
is no base64 to paste.

> **Which tab do I pick?**
> - Old-style website → **Username & password**
> - Login uses a text-message code / 2FA / company SSO → **Session cookie**
> - Modern app / dashboard that uses a token → **API token** (Dynamic if it expires)
> - An identity provider issues the tokens → **OAuth 2.0**
> - The browser pops a login box → **HTTP Digest** or **HTTP Basic**
> - Not sure? Try **Username & password** first; if it only finds 1 page, try the
>   others.

### Advanced (CSRF token, cookies, verification)
Optional extras, only needed for stubborn logins:

- **CSRF field name** — a hidden security field some login forms require.
- **Verify URL** — a page that only loads when logged in (e.g. a dashboard). The
  scanner opens it to *confirm* the login actually worked.
- **Success text** — a word that appears on that page only when logged in (e.g.
  `Logout` or your name). Helps confirm the session is valid.
- **One-time code secret** — for a test account with MFA: the secret its authenticator
  app was set up with (the text shown under "can't scan the QR code", or the whole
  `otpauth://` link). The scanner types the current code each time it signs in,
  including when it signs in again during the scan. Stored encrypted, never shown again.
- **Signed out when a page says** / **Signed out when sent to** — only for an app the
  scanner cannot read on its own: one that answers a signed-out request with an
  ordinary page ("Your session has expired"), or sends it to an SSO address. The scan
  then notices it was signed out, and signs in again.

Most demos don't need these.

**Check sign-in** (top of the login box) signs in once, as the scan would, without
starting a scan. It shows whether the login worked and whether a signed-in page looks
different from a signed-out one. If they look the same, the scan cannot tell when its
session ends: set a Verify URL that only signed-in users can open, or Success text.

### Sign-in profiles: one login for several targets

When many apps share one login (a company SSO account, or one test account across an
estate), save it once under **Manage → Sign-in profiles** instead of typing it into
every scan:

1. Click **New profile**, give it a name, and list the **hosts it is for**, one per line.
   `*.example.com` covers every subdomain of example.com (not example.com itself; add
   that line too if you need it). A profile for every host (`*`) is refused.
2. Enter the login (username and password, with a one-time code secret if the login
   asks for one) or a token header, and save. The password or token is stored encrypted
   and never shown again; to change it, edit the profile and tick **Replace the stored
   sign-in**.
3. In **New scan**, turn on **Authenticated scan** and choose the profile under
   **Sign in with**. The credential tabs disappear: the profile replaces them. A
   profile that is not for the target's host is greyed out, and the server refuses it
   anyway. **Check sign-in** works with a profile too.

A group scan can use a profile as well (**Sign in with** on the group form), provided
it is for every address in the group. A saved target can keep a profile: change the
profile's password once and every target using it signs in with the new one. A
profile still in use by a saved target cannot be deleted.

Saving a profile authorizes nothing. When a scan uses it, its login page must be in
scope and authorized, exactly as for a login typed into the form. **Other accounts**
(for authorization testing) can still be added beside a profile.

### Other accounts: testing who can reach what

Whether one user can read another user's data, or reach an admin page, cannot be judged
from one account. Turn on **Other accounts (authorization testing)** and add up to five:

- Sign the scan in (above) as the **most privileged** account you have, usually an
  admin. The scan crawls as that account and finds its objects and pages.
- For each other account give a **label** (`member`, `guest`, `customer-b`), how it
  compares with the main account, and its login or token:
  - **Less privilege, must not see its data**: asked for the main account's objects
    (IDOR/BOLA) *and* for the pages the app offers only the main account (privilege
    escalation).
  - **Less privilege, same team**: a teammate who may see the main account's data, so it
    is asked only for the admin pages. Without this choice, every teammate reading the
    team's posts would be reported.
  - **Another customer or tenant**: asked for the main account's objects only.
- Objects are looked for in query strings, form and JSON fields, API definitions, and
  pages the crawl found with an id in the path (`/posts/<id>`). For those pages the scan
  compares only the object's own text (what that page shows and a page in the same layout
  does not), so menus, banners and the signed-in name never count as the object.
- A finding names every account that got through, e.g. "IDOR / BOLA — member and
  guest read another user's object".
- **Check sign-in** signs these accounts in too and lists how each did, so a wrong
  password shows before the scan. During a scan, an account that cannot sign in is named
  in the coverage notes with the reason, and the scan carries on with the others. The
  scan page shows each account's sign-in result under **Authenticated**.

These accounts are stored encrypted and never shown again. A saved target keeps them.

---

### Scan changed pages

On a finished scan's page, **Scan changed pages** crawls the whole site again but sends
attacks only to pages that are new, or whose inputs (form fields, query parameters)
changed since that scan. Unchanged pages are still crawled and get the passive and
site-wide checks. Their earlier findings are listed as **carried, not re-tested**, and
the next comparison never calls them fixed. A page whose code changed behind the same
inputs counts as unchanged, so keep running full scans on a schedule.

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
| **Inputs tested** | How many of the form fields / parameters it planned to test it actually tested, e.g. "106 of 273" when a time limit stopped it. The number found by the crawl is shown underneath |
| **Authenticated** | Whether it was logged in (Yes/No) |

### Coverage — what the scan could and couldn't test
Read this box before the findings. It lists anything that limited the scan, each with
a button to fix it:

- **"Looks like a single-page application… JavaScript rendering was off"** — click
  **Enable JS rendering & re-run**.
- **"No credentials were provided"** — the logged-in part of the site wasn't tested.
  Click **Add credentials & re-run**.
- **"answered with a Cloudflare (or other) bot-challenge page"** — a firewall blocked
  the scanner, so the results describe the firewall, not your site. Ask whoever runs
  the firewall to allow the scanner's address, then re-run.
- **"The target rate-limited the scanner"** — the site pushed back. Click **Lower
  rate limit & re-run**.

A short scan with an empty findings list is **not** proof the site is safe if this
box lists gaps.

### Since last scan
If you have scanned the same site before, this box shows what changed: **New**,
**Regressed** (was fixed and came back), **Severity up**, and **Fixed**.

### Findings
Findings are sorted by severity: **Critical → High → Medium → Low → Info**. Click one
to open it:

- **Summary** shows the evidence and how the finding was established.
  **Confirmed** means the site demonstrated it in response to what the scanner sent.
  **Observed** means it was read directly from what the site sent (a header, a
  certificate, a DNS record). **Inferred: confirm by hand** means the scanner
  concluded it from indirect signals, such as timing or a difference between two
  responses. Check these before acting on them; the note says how. The risk rating
  and compliance gaps count only confirmed and observed findings.
- **Request** and **Response** show exactly what was sent and what came back.
  **Copy as cURL** gives you a command that reproduces it.
- **Status** records your decision. Marking something **false positive** or
  **accepted risk** asks for a short reason, which is kept for auditors.
- **Retest** checks just that one finding again. It sends no login, so a finding
  found while signed in, or one about the whole site, is retested from its scan
  instead (below).
- **Create ticket** sends it to Jira, GitHub, GitLab or Linear, if an admin has set
  one up.

You can download the full report as **PDF**, **HTML**, **JSON**, or **SARIF**, and
the compliance report as **HTML**, **CSV** or **PDF**, using the buttons on the
results page.

> **"Pages crawled: 1" on a modern app?** Check the Coverage box first; it usually
> says why. If JS rendering was off, tick **JS / SPA (browser)**. If the app is behind
> a login, set up the login tab too.

---

## After the scan: the Issues page

**Issues** combines findings from every scan, so the same problem found three times
shows once. From there you can filter, pick several issues and change them together,
assign them to someone, and see how long each has been open. An **overdue** label
means an issue has passed its fix-by date: 7 days for critical, 30 for high, 90 for
medium, 180 for low.

**Retest open findings**, on a finished scan's page, checks whether the fixes held. It
runs only the checks of that scan's open findings, only on their pages and inputs, with
the same settings and login, so it takes minutes rather than a full scan's time. When it
finishes, each finding is marked **fixed** if it did not come back where the retest
really tested it, or **confirmed** if it did. A finding the retest could not test keeps
its status and is listed as **not re-tested**.

**Schedules** runs a scan automatically, for example every night.

---

## Quick Recipes

### A. Quick look at a public website (safe, no login)
- Target URL: your site
- Scan policy: **Light** for a gentle first pass, or **Full scan** for a real test
- JS / SPA: leave it as it is (ticked)
- Authorized by + confirm: fill in
- **Start scan**

### B. A classic login website (username + password)
- Target URL: the area behind login, e.g. `.../dashboard`
- Active: **on**
- Authenticated scan: **on** → **Username & password** tab
  - Login URL, your email + password, field names `email` / `password`
- Confirm → **Start scan**

### C. A modern app / dashboard (React, Vue, Angular)
- Target URL: the app, e.g. `https://app.example.com/`
- Active: **on**, and keep **JS / SPA (browser)** ticked
- Authenticated scan: **on** → **Username & password** tab, **Log in with a real
  browser** ticked
  - Login URL, email + password, and any other field, e.g. `Organization=acme`
- Confirm → **Start scan**

### D. An app with a one-time code, SSO or CAPTCHA
- Record a session: `dast-scan record-session https://app.example.com/login`
- Authenticated scan: **on** → **Browser session** tab → choose `session.json`
- Verify URL: a page behind the login, e.g. `.../dashboard`
- Confirm → **Start scan**

---

*Reminder: authorized testing only. Keep credentials and tokens private — treat them
like passwords.*
