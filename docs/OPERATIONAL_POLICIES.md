# NovaScan — Operational Policies

**Scan procedures · Report templates · Dispute resolution**
Document version 1.0 · Prepared for customer review · 2026-07-30

---

## 0. How to read this document

This document defines **how scanning is conducted as a service**: who authorizes it,
how a scan is planned and run, what you receive afterwards, and what to do when you
believe a finding is wrong.

Technical detail on the tooling itself — architecture, detection methods, verification,
accuracy — is in the companion document
[TECHNICAL_DOCUMENTATION.md](TECHNICAL_DOCUMENTATION.md).

**Timeframes and service levels in this document are stated defaults.** They are the
values we operate to unless a signed engagement agreement or SLA specifies otherwise,
in which case the agreement takes precedence. Sections marked **[Agree per engagement]**
must be filled in during onboarding.

---

## 1. Scope of these policies

| Applies to | Does not apply to |
|---|---|
| All authenticated and unauthenticated DAST scans run with NovaScan against customer systems | Manual penetration testing engagements (separate methodology and rules of engagement) |
| Scheduled, ad-hoc, and CI/CD-triggered scans | Static analysis (SAST) or dependency scanning outside NovaScan's component check |
| Reports, findings, and remediation tracking produced by those scans | Third-party systems the customer does not own or control |

---

## 2. Roles and responsibilities

| Role | Held by | Responsibilities |
|---|---|---|
| **Authorizing Officer** | Customer | Confirms in writing that the customer owns or is permitted to test each target. Named on the authorization record |
| **Scan Operator** | Service provider | Configures scope, runs scans, monitors execution, produces reports |
| **Technical Contact** | Customer | Day-to-day point of contact; receives scan-window notifications; can request an abort |
| **Application Owner** | Customer | Receives findings, decides remediation, submits disputes |
| **Risk Owner** | Customer | Accepts residual risk where a finding will not be remediated |
| **Platform Administrator** | Service provider | Manages NovaScan tokens, roles, upgrades, and retention |

### RACI summary

| Activity | Authorizing Officer | Scan Operator | Technical Contact | App Owner | Risk Owner |
|---|:--:|:--:|:--:|:--:|:--:|
| Grant target authorization | **A/R** | C | I | I | I |
| Define scope and exclusions | A | **R** | C | C | I |
| Approve destructive-tier testing | **A** | R | C | C | I |
| Execute scan | I | **R** | I | I | — |
| Abort a running scan | I | **R** | **R** | I | — |
| Deliver report | — | **R** | I | **A** | I |
| Triage / dispute a finding | — | C | I | **R** | I |
| Accept residual risk | I | I | I | C | **A/R** |

*R = responsible · A = accountable · C = consulted · I = informed*

---

## 3. Scan classification

Every scan is classified before it runs. The classification determines which approvals
are needed and which checks are permitted.

| Class | Profile | Checks permitted | Approval required | Typical environment |
|---|---|---|---|---|
| **Class 1 — Passive** | Light | Passive and recon only. No payloads | Standing authorization | Production |
| **Class 2 — Standard** | Deep | Passive, safe, and intrusive. No destructive tier | Standing authorization + scan window agreed | Production (off-peak) or staging |
| **Class 3 — Extended** | Deep + dynamic + OAST | Adds browser-driven and out-of-band confirmation | Per-scan approval from Technical Contact | Staging preferred |
| **Class 4 — Destructive** | Deep + `--allow-destructive` | Adds brute-force, rate-limit exhaustion, request smuggling, business-logic tampering | **Written per-scan approval** from Authorizing Officer | **Non-production only**, unless explicitly agreed in writing |

> **Class 4 default position:** destructive-tier checks are **off**. They send real
> login attempts, real OTP attempts, and real quota-consuming traffic. They will
> trigger account lockouts and alerting. They are never enabled against production
> without a signed, scan-specific approval.

---

## 4. Authorization policy

**No scan may be run against any host without a stored authorization record.** This is
enforced technically, not procedurally — a scan of an unauthorized target is refused
with HTTP 403 before any request is sent.

### 4.1 Requirements for a valid authorization

1. **Written confirmation** from the customer's Authorizing Officer that the customer
   owns the target or holds documented permission to test it.
2. **A named human attester** — recorded on the authorization record and carried into
   every report as an attestation.
3. **Explicit target list** — hosts, schemes, and ports. Wildcards must be justified.
4. **Explicit exclusions** — paths, endpoints, or subdomains that must not be touched.
   Exclusions always win over inclusions.
5. **Validity period** — authorizations are time-bounded and must be renewed.
   **[Agree per engagement — default: 12 months]**

### 4.2 Third-party hosted systems

If any in-scope system is hosted by a third party (cloud provider, SaaS platform,
managed service), the customer is responsible for confirming that provider's testing
policy permits it and for obtaining any required notification or approval. The Scan
Operator will request written confirmation before adding such a target.

### 4.3 Withdrawal

Authorization may be withdrawn at any time by the Authorizing Officer in writing.
Withdrawal takes effect immediately: any running scan against that target is aborted
and the authorization record is revoked.

---

## 5. Scan procedure

### 5.1 Phase 1 — Pre-engagement (once per engagement)

| Step | Owner | Output |
|---|---|---|
| 1.1 Confirm target inventory | Customer | Signed target list |
| 1.2 Obtain authorization | Authorizing Officer | Authorization record with named attester |
| 1.3 Define scope rules and exclusions | Scan Operator + Technical Contact | Scope configuration |
| 1.4 Agree scan windows and cadence | Both | Scan calendar |
| 1.5 Provide test credentials (if authenticated scanning) | Customer | Dedicated, clearly-labelled test accounts |
| 1.6 Agree escalation contacts and abort channel | Both | Contact matrix (§10) |
| 1.7 Allowlist scanner source IPs in WAF/IPS if required | Customer | Confirmed connectivity |

**Test credentials must be dedicated test accounts, never real user or administrative
accounts.** For access-control (IDOR/BOLA) testing, two accounts of comparable
privilege are required. Credentials are stored encrypted, used only for the agreed
scans, masked in all evidence and reports, and destroyed at engagement end.

### 5.2 Phase 2 — Scan planning (per scan)

| Step | Detail |
|---|---|
| 2.1 Select classification | Class 1–4 per §3 |
| 2.2 Obtain class-specific approvals | Class 3: Technical Contact. Class 4: written Authorizing Officer approval |
| 2.3 Set boundaries | Crawl depth, page cap, request budget, time budget |
| 2.4 Confirm rate limits | Default 5 concurrent requests, 100 ms minimum per-host interval. Lower on request |
| 2.5 Issue notification | **[Default: at least 2 business days before a Class 2+ scan]** |

**Scan notification template**

> **Subject:** Scheduled security scan — {target} — {date}
>
> - **Target(s):** {hosts and ports}
> - **Exclusions:** {paths not in scope}
> - **Classification:** Class {n} — {profile}
> - **Window:** {start} to {end}, {timezone}
> - **Expected load:** max {n} concurrent requests, ≥{n} ms between requests per host
> - **Expected side effects:** {e.g. WAF alerts, entries in application logs, test-account activity}
> - **Source IPs:** {addresses}
> - **Abort contact:** {name, phone, email} — available for the full window
>
> No action is required unless you wish to reschedule or abort.

### 5.3 Phase 3 — Execution

1. **Pre-flight verification** — scope and authorization confirmed active; connectivity
   to the target confirmed; the exclusion list re-checked.
2. **Recon** — non-intrusive surface mapping.
3. **Crawl** — static, dynamic, or import-driven discovery of injectable inputs.
4. **Detection** — checks run subject to the classification's permitted risk tier.
5. **Monitoring** — the Scan Operator monitors scan status and target health signals
   for the duration of a Class 2+ scan.
6. **Completion** — reports generated; notification delivered.

### 5.4 Abort criteria — a scan is stopped immediately if

| Trigger | Actioned by |
|---|---|
| The customer requests an abort, by any channel | Scan Operator, immediately, no questions asked first |
| Target performance degradation or error rates attributable to the scan | Scan Operator |
| The scan reaches a target outside the agreed exclusion list | Automatic (scope gate) + investigation |
| Authorization is withdrawn or expires mid-scan | Automatic |
| Unexpected state change is observed on the target | Scan Operator |
| A production incident is declared for any reason | Scan Operator |

Aborts are performed via the dashboard, `POST /scans/{id}/cancel`, or the CLI. The
governor terminates the scan cleanly and preserves partial results. **An abort is never
treated as a failure or as grounds for dispute** — the partial report is issued with
the abort reason and coverage stated.

This is separate from the CI/CD gate. In a pipeline, a scan that did not complete
(aborted, stopped by its time budget, or one that lost its login) exits with code 3 by
default and so fails the build: finding nothing in the part that was not tested is not
a pass. That is a signal to the pipeline, not a judgement on the engagement. Pipelines
that should accept partial results run the client with `--allow-partial`.

### 5.5 Phase 4 — Post-scan

| Step | Timing (default) |
|---|---|
| 4.1 Operator quality review of findings | Within 1 business day of completion |
| 4.2 Report generation and delivery | **[Default: within 2 business days of completion]** |
| 4.3 Findings walkthrough (Class 2+) | On request, within 5 business days |
| 4.4 Dispute window opens | On report delivery (§8) |
| 4.5 Retest of remediated findings | On request, or at the next scheduled scan |

### 5.6 Scan cadence — recommended default

**[Agree per engagement]**

| Environment | Class | Cadence |
|---|---|---|
| Production | Class 1 (passive/recon) | Weekly |
| Production | Class 2 (standard) | Monthly, off-peak window |
| Staging | Class 3 (extended) | Per release candidate |
| Staging / pre-production | Class 4 (destructive) | Quarterly, or before a major release |
| CI/CD pipeline | Class 1–2 via `dast-scan` | Every pull request, gated on `--fail-on high` |

---

## 6. Data handling

### 6.1 What is captured

For each finding, NovaScan stores the request/response transaction that proved it —
this is the evidence a reviewer replays to confirm the result.

### 6.2 Protective controls

| Control | Behaviour |
|---|---|
| Credential masking | Applied automatically at a single chokepoint on every finding, regardless of which check produced it. Authorization headers, cookies, and known credential fields are masked |
| Body capping | Response bodies are truncated to bound the volume of captured data |
| Report escaping | All payloads are HTML-escaped in reports — a report containing a stored-XSS payload is safe to open |
| Reproduction safety | `curl` commands are shell-quoted so that pasting one does not execute an injection payload on the analyst's machine |

### 6.3 Handling of incidentally captured sensitive data

A scan may incidentally capture data that is itself sensitive — for example, when the
finding *is* an exposure of personal data or secrets. Where this occurs:

1. The finding is flagged as containing sensitive evidence.
2. The evidence is disclosed only to the named recipients in §7.4.
3. If live credentials, API keys, or personal data are exposed, the Scan Operator
   notifies the Technical Contact **out of band, within 4 hours of discovery**, ahead
   of the report.
4. On customer request, the evidence is redacted from the retained record after the
   finding is confirmed.

### 6.4 Retention and residency

| Item | Default retention |
|---|---|
| Scan results and findings | **[Agree per engagement — default: 12 months]** |
| Reports | Retained for the engagement term plus **[default: 12 months]** |
| Audit log | Retained for the engagement term plus **[default: 24 months]** — it is the evidence of authorized conduct |
| Test credentials | Destroyed at engagement end |

All data remains within the customer's own deployment environment. NovaScan runs
self-contained on customer infrastructure; scan data, target information, and findings
are not transmitted to any external service.

### 6.5 Critical finding escalation

Findings scored **Critical**, and any finding demonstrating remote code execution,
authentication bypass, or exposure of personal data at scale, are escalated to the
Technical Contact **within 4 hours of verification**, out of band and ahead of the
scheduled report.

---

## 7. Report templates

### 7.1 Report set

| Report | Format | Audience | Delivered |
|---|---|---|---|
| **Executive summary** | PDF / HTML | Management, risk | Every Class 2+ scan |
| **Technical findings report** | HTML / PDF | Application owners, developers | Every scan |
| **Machine-readable results** | JSON | Integration, ticketing | Every scan |
| **Code-scanning results** | SARIF 2.1.0 | Security engineering, GitHub code scanning | On request / CI runs |
| **Pipeline results** | JUnit XML | CI/CD | CI runs |
| **Compliance mapping** | HTML / JSON | Audit, compliance | On request or per agreed cadence |
| **Differential report** | HTML | Application owners | Every scan after the first |
| **Retest report** | HTML | Application owners, risk | After remediation |
| **Campaign roll-up** | HTML / JSON | Management | Multi-target programmes |

### 7.2 Executive summary — template

```
1. Engagement details
   Target(s) · classification · scan window · profile · authorization attestation

2. Result at a glance
   Total findings by severity: Critical / High / Medium / Low / Informational
   Change since previous scan: new · fixed · persisting

3. Risk narrative
   The three most material findings in plain language: what an attacker could do,
   and what it would cost the business.

4. Remediation priorities
   Ranked action list with target dates against the SLA in §7.6.

5. Coverage statement
   What was tested, what was not, and why. Includes the standing coverage-limitations
   panel (§7.5).

6. Compliance position
   Control-by-control status for the applicable frameworks, expressed as
   "gap" or "no issues observed" — never as "compliant".

7. Attestation
   Scope, authorization record, named attester, and audit-log reference.
```

### 7.3 Technical finding — template

Every finding is reported in this structure. Nothing is reported without evidence.

```
Finding ID          Stable cross-scan fingerprint
Title               Vulnerability class and location
Severity            Critical / High / Medium / Low / Informational
CVSS v3.1           Base score and full vector string, derived from declared metrics
Confidence          0.00–1.00
Classification      CWE-nnn · OWASP Top 10 category · OWASP API Top 10 category
Status              new / confirmed / false_positive / accepted_risk / fixed

Affected            URL · HTTP method · parameter · location (query/body/header/cookie)

Description         What the vulnerability is and why it matters in this context.

Evidence            The exact request sent and the response received that proved it.
                    Credentials masked; bodies capped.

Verification        How it was confirmed — differential response, deterministic
                    marker, time-based inference, out-of-band callback, or
                    live-sink confirmation.

Reproduction        A shell-safe curl command built from the captured transaction.

Remediation         Specific, actionable guidance for this finding.

References          CWE, OWASP, and vendor documentation links.
```

### 7.4 Distribution and classification

| Report | Classification | Recipients |
|---|---|---|
| All reports | **Confidential — security sensitive** | Named recipients only |
| Executive summary | Confidential | Authorizing Officer, Risk Owner, Technical Contact |
| Technical findings | Confidential | Application Owner, development team, Technical Contact |
| Findings containing sensitive evidence | **Restricted** | Technical Contact and Application Owner only |

Reports are delivered over an agreed secure channel **[Agree per engagement]**. Reports
must not be forwarded outside the named recipient list without the Authorizing
Officer's approval. Onward disclosure to auditors or regulators is permitted at the
customer's discretion; the customer owns the reports.

### 7.5 Standing coverage-limitations panel

Every report carries this panel. It is not boilerplate — it prevents a report from
implying that a category was covered when it was not.

> **Covered by automation, partially:**
> - *MFA bypass* — brute-forceable OTP is tested. A bypass that skips the second
>   factor entirely, or abuses backup/recovery codes, requires manual testing.
> - *Business logic* — negative and zero price/quantity tampering is tested.
>   Multi-step workflow bypass, coupon stacking, and price-derivation abuse require
>   manual testing.
>
> **Proven as exposure, not as exploitation:**
> - *Insecure deserialization* — a live sink is confirmed; code execution is not
>   demonstrated.
> - *JWT key-source weaknesses* — the weakness is confirmed; weaponisation is manual.
>
> **Capabilities not enabled in this scan:** {listed explicitly per scan — dynamic
> browser mode, out-of-band collaborator, destructive tier, second identity}

### 7.6 Remediation service levels — recommended default

**[Agree per engagement]**

| Severity | Acknowledge | Remediate or formally accept | Retest |
|---|---|---|---|
| Critical | 24 hours | 7 calendar days | On fix notification |
| High | 2 business days | 30 calendar days | On fix notification |
| Medium | 5 business days | 90 calendar days | Next scheduled scan |
| Low | 10 business days | Next major release | Next scheduled scan |
| Informational | — | Discretionary | — |

Where a finding will not be remediated within the SLA, it moves to the risk-acceptance
process (§9), not to silence.

---

## 8. Dispute resolution process

A finding you believe is wrong is a legitimate outcome, not a confrontation. This
process exists so that disputes are resolved on evidence, within a defined time, with
a written record. **A disputed finding is not chased for remediation while the dispute
is open.**

### 8.1 Grounds for dispute

| Ground | Meaning | Example |
|---|---|---|
| **A — False positive** | The reported behaviour does not occur, or does not constitute the vulnerability reported | The reflected value is escaped in a context where it cannot execute |
| **B — Incorrect severity** | The vulnerability is real, but the CVSS metrics or severity band misrepresent it in this environment | Reported as network-accessible, but the endpoint is only reachable from an internal segment |
| **C — Compensating control** | The vulnerability is real and exploitable in isolation, but a control outside the scanner's view prevents exploitation | A WAF rule or upstream authorization layer blocks the vector |
| **D — Out of scope** | The finding relates to an asset or path that was excluded, or that the customer does not own | A finding against a third-party embedded widget |
| **E — Duplicate** | The finding is the same underlying issue as another already reported | Same root cause reported at two URLs |

> Note on Ground C: a compensating control changes the **risk**, not the **defect**.
> These are typically resolved as *accepted risk* with the control documented, rather
> than as *false positive*, so the underlying defect is not lost from the record.

### 8.2 How to submit a dispute

Disputes may be submitted through any of:

- The dashboard — set the finding's status and attach a rationale.
- The API — `POST /findings/{fingerprint}/triage`.
- Email to the Scan Operator, quoting the **Finding ID (fingerprint)**.

### 8.3 What a dispute must include

| Field | Required |
|---|---|
| Finding ID (fingerprint) | Yes |
| Ground for dispute (A–E) | Yes |
| Statement of the disputed claim | Yes — which specific assertion is wrong |
| Supporting evidence | Yes — see below |
| Submitter name and role | Yes |
| Requested outcome | Yes |

**Supporting evidence by ground:**

- **A (false positive)** — the result of running the report's reproduction `curl`
  command, or an explanation of why the observed response does not constitute the
  vulnerability. Application logs or source excerpts strengthen the case considerably.
- **B (severity)** — the environmental facts that change the CVSS metrics — network
  exposure, privileges genuinely required, actual data sensitivity.
- **C (compensating control)** — identification of the control, and evidence it applies
  to this specific vector. A statement that "the WAF handles it" is not sufficient; a
  blocked request demonstrating it is.
- **D (out of scope)** — the asset ownership or exclusion-list reference.
- **E (duplicate)** — the Finding ID of the original.

### 8.4 Timeline

| Stage | Owner | Default timeframe |
|---|---|---|
| Dispute window opens | — | On report delivery |
| **Submission deadline** | Customer | **[Default: 15 business days from report delivery]** |
| Acknowledgement | Scan Operator | 1 business day |
| Level 1 technical review | Scan Operator | 5 business days from acknowledgement |
| Written determination issued | Scan Operator | With the Level 1 outcome |
| Escalation to Level 2 | Customer | 5 business days from determination |
| Level 2 review and determination | Senior reviewer | 10 business days |
| Escalation to Level 3 | Customer | 5 business days from Level 2 determination |
| Level 3 determination | Joint review board | 15 business days |

Findings disputed after the submission deadline are still reviewed, but on a
best-effort basis outside the SLA.

### 8.5 Escalation ladder

**Level 1 — Technical review (Scan Operator)**
The Scan Operator re-examines the captured evidence, re-runs the finding's exact check
via `POST /findings/{fingerprint}/retest`, and assesses the customer's evidence. Most
disputes resolve here. Outcome is issued in writing with reasoning.

**Level 2 — Independent senior review**
Conducted by a reviewer who was not involved in the original scan or the Level 1
determination. Where the dispute concerns detection logic, the reviewer examines the
check's verification method directly. May include a joint technical call with the
Application Owner.

**Level 3 — Joint review board**
The customer's Risk Owner and the service provider's security lead review the finding
together against the evidence and the Level 1 and 2 determinations. Where agreement
cannot be reached, the position is recorded as **"disputed — unresolved"** with both
positions documented in full in the report. A disagreement is documented, never erased.

**[Agree per engagement]** Whether Level 3 may be further escalated to an independent
third-party assessor, and who bears that cost.

### 8.6 Outcomes

| Outcome | Recorded status | Effect |
|---|---|---|
| **Dispute upheld — false positive** | `false_positive` | Removed from the active findings count. Persists across future scans via fingerprint, so it does not reappear as new |
| **Dispute upheld — severity revised** | `confirmed`, severity amended | Report reissued with corrected CVSS metrics and rationale |
| **Dispute upheld — out of scope** | Withdrawn | Removed; the exclusion list is corrected to prevent recurrence |
| **Dispute upheld — duplicate** | Merged | Consolidated under the original Finding ID |
| **Dispute resolved as accepted risk** | `accepted_risk` | Finding stands; compensating control documented; risk formally accepted by the Risk Owner (§9) |
| **Dispute not upheld** | `confirmed` | Finding stands with written reasoning. Remediation SLA resumes from the determination date |
| **Unresolved at Level 3** | `disputed — unresolved` | Both positions recorded in full in all subsequent reports |

### 8.7 Record-keeping and systemic correction

Every dispute is recorded with: Finding ID, ground, evidence submitted, reviewer,
determination, reasoning, date, and escalation history. Records are retained for the
engagement term plus **[default: 24 months]**.

**Upheld false positives are treated as a defect in the tooling, not as an
administrative outcome.** Each is analysed for root cause. Where a detection check
produced it, the check's verification logic is corrected and a regression case is added
to the labelled benchmark corpus so the same false positive cannot recur. Where a
pattern of upheld disputes emerges against a single check, that check is reviewed and
may be suspended pending correction — the customer is notified when this occurs.

A dispute summary — volume, grounds, outcomes, and corrective actions taken — is
included in the periodic service review (§11).

---

## 9. Risk acceptance

Where a finding is genuine but will not be remediated, it moves to formal acceptance
rather than remaining open indefinitely.

| Requirement | Detail |
|---|---|
| Accepted by | The named Risk Owner — not the Application Owner or the development team |
| Recorded as | `accepted_risk`, with rationale |
| Must document | Business justification, any compensating controls, and the residual risk |
| Review date | Mandatory. **[Default: 12 months, or sooner for High and Critical]** |
| Behaviour in reports | Reported separately from open findings, never hidden. Re-surfaced at the review date |

Critical and High findings require Risk Owner sign-off with an explicit review date;
they cannot be accepted silently or indefinitely.

---

## 10. Contact and escalation matrix

**[Complete during onboarding]**

| Purpose | Customer contact | Service provider contact | Channel | Availability |
|---|---|---|---|---|
| Routine scan coordination | | | | Business hours |
| **Abort a running scan** | | | | **For the full duration of every scan window** |
| Critical finding escalation | | | | 24×7 |
| Report delivery and queries | | | | Business hours |
| Dispute submission (Level 1) | | | | Business hours |
| Dispute escalation (Level 2) | | | | Business hours |
| Dispute escalation (Level 3) | | | | Scheduled |
| Authorization changes | | | | Business hours |

---

## 11. Governance and service review

| Activity | Frequency |
|---|---|
| Service review — findings trends, remediation SLA performance, dispute summary, coverage changes | **[Default: quarterly]** |
| Authorization record review and renewal | **[Default: annually, or on target change]** |
| Scope and exclusion list review | Before each Class 2+ scan |
| Policy review | Annually, or on material change to the service |
| Detection catalogue change notification | On release — customers are notified of new, changed, or suspended checks |

**Change notification.** Where a new detection check is added or an existing check's
logic changes materially, the change is noted in the next report's coverage statement.
This matters for trend interpretation: a rise in finding count may reflect improved
detection rather than degraded security posture, and reports must make that
distinguishable.

---

## 12. Incident handling

If a scan causes or is suspected to have contributed to a service disruption:

| Step | Timing |
|---|---|
| 1. Abort the scan immediately | On first indication |
| 2. Notify the Technical Contact | Within 30 minutes |
| 3. Preserve the audit log and scan record | Immediate — this is the factual record of every request sent |
| 4. Provide a preliminary factual account: requests sent, rate, timing, targets | Within 4 hours |
| 5. Joint root-cause review | Within 5 business days |
| 6. Written incident report with corrective actions | Within 10 business days |
| 7. Suspend scanning against the affected target pending review | Immediate, until jointly agreed to resume |

The append-only audit log records every request, refusal, authorization, and scan
start/stop. It is the authoritative record for determining what the scanner did and did
not do during an incident window, and it is preserved unmodified.

---

## 13. Policy acceptance

| | Customer | Service provider |
|---|---|---|
| Name | | |
| Role | | |
| Signature | | |
| Date | | |

---

*Document ends. Companion documents: [Technical Documentation](TECHNICAL_DOCUMENTATION.md) ·
[AI Governance & Assurance](AI_GOVERNANCE_AND_ASSURANCE.md).*
