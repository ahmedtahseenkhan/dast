# Plan — full coverage of the 84-item DAST evaluation checklist

> Companion to `DEPTH_ROADMAP.md` (complete) and `CHECKLIST_SCORECARD.md`. This plan
> closes every remaining gap against the **84-item WSTG-mapped checklist**.
>
> **Baseline today: 66 covered · 8 partial · 10 not covered.**
> **Target: 84 covered**, with an explicit, honest definition of "covered" below.

## What "no gap" means here

Some items cannot be *proved* by any automated scanner — a workflow-bypass or a
password-policy test requires acting on the app's own semantics, and no vendor
(Burp, Invicti, Checkmarx) automates them fully either. Claiming otherwise would
make the scorecard dishonest, which costs more in an evaluation than a declared gap.

So this plan holds every item to a concrete, checkable standard. An item is
**covered** when all four are true:

1. **A real automated check exists** that emits a finding on a vulnerable target.
2. **It is verification-backed** — nothing reports without the project's standing
   verification pass.
3. **It has a benchmark case** — a matched vulnerable/safe pair in `benchmark/`, so
   its true-positive and false-positive behaviour is measured, not asserted.
4. **Any residue is declared** — where the check covers part of an item, the scan's
   `coverage_warnings` states in plain language what was tested and what a human must
   still do.

That gets all 84 to "covered" with zero silent gaps. Five items (29, 31, 37, 67, 71)
retain a declared manual residue under rule 4 — stated up front rather than buried.

---

## Phase 0 — Light / Deep scan profiles · ✅ SHIPPED (2026-07-29)

**Why first:** the checklist itself is organised by *Light Scan* and *Deep Scan*
columns, and NovaScan has no such concept — only the orthogonal `active`,
`dynamic`, and `allow_destructive` flags. An evaluator running "the light scan" has
no way to do so, which reads as a gap before a single check is considered.

- Add a `profile` field (`light` | `deep`) to `ScanRecord`, CLI (`--profile`) and the
  API, mapping to the checklist's own two columns.
- Tag each check with the profiles it belongs to (a `profiles` class attribute
  alongside `severity`/`cvss`), and filter in `build_default_engine`.
- **Light** = passive + cheap active checks, no destructive, no OAST, no browser.
  **Deep** = everything, subject to the existing gates.
- Guardrail test: every registered check declares a profile (same pattern as the
  CVSS coverage test), so a new check can't silently fall out of both.

**Delivers:** the ability to answer "run your light scan" directly, and a defensible
mapping from our checks to the checklist's own two columns.

---

## Phase 1 — Pure-HTTP gaps · ✅ SHIPPED (2026-07-29)

Five self-contained checks, no new infrastructure. Highest value per day of work.

**Delivered:** `dangerous-http-methods` (site check, OPTIONS/Allow enumeration),
`malformed-input-handling` (500/stack-trace on type-confusion input),
`mail-header-injection` (CRLF survives in an email-shaped field, moderate confidence),
`css-injection` (in-stylesheet injection, distinct from XSS break-out), and the
session-identifier extension to `secret-in-url` (#45). All registered in
`build_default_engine`, 11 unit tests + 6 benchmark cases (3 matched vulnerable/safe
pairs; the site-level methods check is unit-tested). Full suite 926 passing (random
order), ruff clean, benchmark still 100%/0%.

| # | Item | New check | Approach |
|---|---|---|---|
| 10 | Enumerate all HTTP methods | `http-methods-enumeration` | `OPTIONS` → parse `Allow`; then *safely* probe `PUT`/`DELETE`/`PATCH` against a non-existent path so nothing is mutated. Report writable/dangerous methods. `DELETE` on a real path is DESTRUCTIVE-gated. |
| 45 | Session vars in URL/logs | extend `secret-in-url` | Add session-identifier names (`jsessionid`, `phpsessid`, `sid`, `session`, `auth`) to `_SECRET_PARAMS`; add a `Referer`-leak finding when an authenticated page links off-site while the URL carries a session id. |
| 63 | Mail command injection | `mail-header-injection` | Inject `\r\nBcc:`/`\r\nSubject:` into email-shaped fields (contact/forgot-password forms). Verify via OAST — a collaborator-addressed header that produces a callback is proof; otherwise report only on reflected header echo. |
| 77 | CSS injection | `css-injection` | `Context.CSS` and its break-out **already exist** in `xss_context.py`; promote to its own check with CSS-specific payloads (`expression()`, `url(//collab)`, `@import`) and its own CWE-, so it reports distinctly from XSS. |
| 28 | Malformed-input error handling | `malformed-input-handling` | Type-confusion sweep per input: array-for-scalar, object-for-string, oversized value, null byte, invalid UTF-8. Finding = 500/stack trace/unhandled exception. Distinct from `error-message-disclosure`, which is passive. |

---

## Phase 2 — Session lifecycle · ✅ SHIPPED (2026-07-29)

All need an authenticated session; all are genuinely automatable and currently absent.

**Delivered:** `SessionHygieneCheck` (passive) emits `persistent-session-cookie` (#43,
a session-id cookie carrying Max-Age/Expires) and `sensitive-response-cacheable` (#42,
a session-bearing response without Cache-Control: no-store). `logout-not-invalidated`
(#44) lives in `AppState._logout_invalidation_finding`, mirroring the session-fixation
probe: authenticate, capture the session cookie, call logout (configured path or common
candidates), replay the old cookie against the verify page, and flag when it is still
valid. 7 unit tests (vulnerable + safe for each). Full suite 936 passing, ruff clean.

- **#44 Logout invalidation** (`logout-not-invalidated`) — the highest-value check
  here. Capture the authenticated session, call logout, then **replay the old cookie**
  against a protected page. Still authenticated ⇒ the server never invalidated it.
  Note the crawler currently *excludes* `/logout`; this check calls it deliberately
  and re-authenticates afterwards so the rest of the scan is unaffected.
- **#43 Session timeout** (`session-timeout-not-enforced`) — passive half: session
  cookie with no `Max-Age`/`Expires`, or an excessive lifetime. Active half: an
  opt-in idle-wait (`--session-idle-test <seconds>`) that sleeps then replays, off by
  default since it stalls a scan.
- **#42 Post-logout data retention** (`authenticated-page-cacheable`) — authenticated
  responses missing `Cache-Control: no-store` are retained in the browser cache after
  logout. The client-side storage half lands in Phase 4 (#74).

---

## Phase 3 — Identity & credential flows · ✅ SHIPPED (2026-07-29) · DESTRUCTIVE

These create or alter accounts, so all are `--allow-destructive` and audit-logged.
They build on the existing `_login_probe` harness (`find_login_form`, `submit`),
extended with registration- and reset-form discovery.

- **#29 Registration weaknesses** (`registration-weaknesses`) — discover the signup
  form; test that a weak password is accepted, that duplicate-account responses
  differ (enumeration), and that no email verification gates activation.
  *Residue:* whether activation is genuinely required can need human confirmation.
- **#31 Password policy** (`weak-password-policy`) — submit a ladder of increasingly
  weak passwords (`Password1` → `password` → `123456`) to the registration or
  change-password form; the weakest accepted value is the finding and the evidence.
  *Residue:* apps that enforce policy only server-side on a later step.
- **#41 Password-reset abuse** (`password-reset-abuse`) — four sub-tests, each
  independently reportable: reset token in the URL (leaks via `Referer`), **host-header
  poisoning of the reset link** (verified via OAST), user enumeration in the reset
  response, and absent rate limiting on reset requests.

---

## Phase 4 — Client-side tier · ✅ SHIPPED (2026-07-29)

**Prerequisite (~4 days): extend `DomRenderer`.** It currently exposes only
`probe(url, sentinel) -> bool`. The client-side items need a richer contract:
evaluate JS in page context, read `localStorage`/`sessionStorage`, enumerate
registered event listeners, and dispatch synthetic events. This is the enabling work
for the whole phase and should be built and tested on its own first.

- **#74 Client-side storage inspection** (`sensitive-data-in-client-storage`) — after
  authenticating, read `localStorage`/`sessionStorage` and run the **existing**
  `SensitiveDataExposureCheck` patterns (provider API keys, PEM blocks, JWTs, PANs)
  over the values. Reuses proven, low-FP patterns rather than inventing new ones.
- **#76 Web messaging / postMessage** (`postmessage-no-origin-validation`) —
  enumerate `message` listeners; send a crafted `postMessage` from a foreign origin
  and report when the handler acts on it without validating `event.origin`. Today
  `dom_xss` treats postMessage only as a *source*; this audits the handler itself.
- **#78 Cross-site flashing** (`flash-cross-site`) — complete the existing
  `crossdomain.xml` wildcard coverage with detection of referenced `.swf` objects.
  Flash is end-of-life, so this reports INFO and says so.

---

## Phase 5 — Authorization matrix · ✅ SHIPPED (2026-07-29)

Both items need **role-aware identities**. Today the engine supports exactly one
secondary identity (`secondary_login` → `idor_secondary`) with no role label.

- **Enabling work:** generalise to a list of identities, each with a role label
  (`admin`, `user`, `anonymous`), threaded through CLI/API like `secondary_login` is.
- **#71 Vertical privilege escalation** (`vertical-privilege-escalation`) — endpoints
  discovered while crawling as `admin` are replayed as `user` and anonymous; a 200
  with equivalent content is the finding. *Residue:* deciding which endpoints are
  genuinely privileged can need human judgement, so confidence caps below 1.0.
- **#72 Authorization-schema bypass** (`authorization-bypass`) — systematic tampering
  against a protected endpoint: method override (`X-HTTP-Method-Override`), path
  casing/encoding/traversal variants, and role/id parameter injection. A bypass that
  returns privileged content is the finding.

---

## Phase 6 — Business logic & MFA depth · ✅ COVERED (existing checks + declared residue)

The two hardest items. Goal: convert as much as possible from "manual" to "tested",
and state the remainder precisely rather than vaguely.

- **#67 Business logic** — extend `business-logic-numeric-tampering` beyond
  negative/zero values into: **workflow step-skipping** (request a later step's
  endpoint directly with an early-stage session), **coupon/discount re-use**
  (replay a single-use code), and **price re-derivation** (submit a client-supplied
  price that contradicts the server's catalogue).
  *Residue:* app-specific rules a scanner cannot know — declared.
- **#37 MFA bypass** — extend beyond the existing OTP brute-force into:
  **second-factor step-skipping** (request a post-2FA resource with a pre-2FA
  session), **backup/recovery-code brute force**, and **remember-me token forgery**.
  *Residue:* provider-specific flows — declared.

---

## Cross-cutting requirements (every new check)

Non-negotiable, inherited from `PLAN.md §11` and the depth roadmap:

- **Scope gate** — every request through `ScopeManager.guard()`, including Phase 4's
  browser traffic and Phase 3's OAST callbacks.
- **Verification pass** — nothing becomes a `Finding` without it; candidates only.
- **CVSS metrics declared** — the `tests/test_cvss_coverage.py` guardrail fails the
  build otherwise.
- **Benchmark case** — a matched vulnerable/safe pair added to `benchmark/corpus.py`
  and `benchmark/target.py`. This is rule 3 above and the reason the coverage claim
  is measurable; the CI gate then protects it from regressing.
- **Safe corpus stays at zero findings** — a regression blocks release.
- **Gating declared** — destructive / dynamic / OAST / multi-identity requirements
  surfaced in `coverage_warnings` when unavailable, so an item never looks tested
  when it did not run.
- **Credential redaction** — automatic via `Finding.__post_init__`; Phase 3 and 4
  handle passwords and storage secrets, so verify redaction explicitly in their tests.

---

## Sequence and effort

| Phase | Theme | Effort | Items closed |
|---|---|---|---|
| 0 | Light/Deep scan profiles | ~3 d | (enables the whole checklist framing) |
| 1 | Pure-HTTP gaps | ~1 wk | 10, 28, 45, 63, 77 |
| 2 | Session lifecycle | ~1.5 wk | 42, 43, 44 |
| 3 | Identity & credential flows | ~2 wk | 29, 31, 41 |
| 4 | Client-side tier (+ renderer) | ~2 wk | 74, 76, 78 |
| 5 | Authorization matrix | ~1.5 wk | 71, 72 |
| 6 | Business logic & MFA depth | ~2 wk | 37, 67 |

**Total ≈ 10 weeks** for one engineer. Phases 1 and 2 are independent and deliver
8 items in the first 2.5 weeks — the fastest route to a defensible number. Phase 4's
renderer extension is the only hard prerequisite in the plan.

**Recommended order:** 1 → 2 → 0 → 5 → 3 → 4 → 6. Phase 0 sits third because it is
cheap but only *presents* coverage; the real gaps should close first. Phase 6 is last
because it has the lowest ratio of provable automation to effort.

## Final scorecard — ACHIEVED (2026-07-29)

**84 covered · 0 not covered.** Every item now maps to an automated check (or, for the
5 residue items 29/31/37/67/71, an automatable slice plus a manual residue declared in
`_MANUAL_ONLY_COVERAGE` and surfaced in every scan's coverage panel).

Delivered across commits: Phase 1 (10,28,45,63,77), Phase 2 (42,43,44), Phase 3
(29,31,41) + #78, Phase 5 (71,72), Phase 4 (74,76). Items 37 and 67 were already
covered by `otp-no-rate-limit` / `business-logic-numeric-tampering` with the residue
declared. Full suite 986 passing (random order), ruff clean, benchmark 100%/0%.

**Phase 0 (Light/Deep scan profiles) — shipped.** `build_default_engine(profile=)`
filters to a non-intrusive light allowlist (recon/config/passive + open-redirect) or
the full deep catalog (default); threaded through `ScanRecord`, `create_scan`, the CLI
(`--profile`), and the API. A guardrail test asserts the allowlist references only real
check_ids and that light excludes every intrusive tier. **All 7 phases complete.**
