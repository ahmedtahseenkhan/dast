# NovaScan — AI Governance & Assurance

**Deterministic by design · No model, no data egress, air-gap capable**
Document version 1.0 · Prepared for customer review · 2026-10-28

---

## 0. How to read this document

This document answers a governance question: *what "AI" is in this product, how is it
governed, and what does it mean for our data and our audits?*

The short answer is that NovaScan contains **no artificial-intelligence model and no
machine-learning model of any kind**. The capabilities a buyer would look for under an
"AI-powered" heading — triage prioritisation, false-positive reduction, remediation
guidance, executive reporting, schema inference, forecasting — are delivered by
**deterministic, rules-based analysis** that runs entirely on your own infrastructure.
Where this document uses the word "AI", it is describing either (a) a capability a
competitor markets as AI that we provide without one, or (b) a security test NovaScan
performs **against your application's own AI features** — a case covered in §5.

Operational procedure (who authorises a scan, what you receive, dispute handling) is in
[OPERATIONAL_POLICIES.md](OPERATIONAL_POLICIES.md); tooling internals (architecture,
detection methods, verification, accuracy) are in
[TECHNICAL_DOCUMENTATION.md](TECHNICAL_DOCUMENTATION.md). This document is the bridge
between the two for an evaluator assessing AI governance, data residency and assurance.

---

## 1. Design stance

| Principle | What it means in NovaScan |
|---|---|
| **No model in the loop** | There is no large language model, no neural network, no statistical classifier anywhere in the product. The dependency set is a web framework, an HTTP client, an HTML/XML parser, a database layer and cryptography — no `openai`, `anthropic`, `torch`, `tensorflow`, `transformers` or equivalent. There is nothing to download, license, fine-tune or GPU-accelerate. |
| **Deterministic** | The same inputs produce the same outputs. A score, a suppression decision, a forecast or a remediation snippet is computed from stated rules, not sampled from a model, so two runs over the same data agree and a result can be re-derived by hand from the evidence. |
| **Local** | Every analysis step runs inside your deployment, against data already in your database. No scan data, finding, payload, URL or report is sent to the vendor or to any third-party AI service — because there is no such service to send it to. |
| **Explainable** | Every output carries the reason it was produced: a priority score lists its contributing factors, a suppression records the rule that matched, a finding carries the evidence and the exact check that fired. There is no opaque inference to account for. |

The practical consequence, and the reason this is a procurement advantage rather than a
limitation: NovaScan runs on an **air-gapped network** with no loss of analytical
capability, needs **no GPU or AI accelerator**, and introduces **no AI supply-chain or
data-governance exposure** to review.

---

## 2. The capabilities, and how each is delivered without a model

Each row below is a capability commonly presented as "AI-powered". The middle column is
the deterministic mechanism NovaScan uses instead; the technical document section gives
the detail.

| Capability | Deterministic mechanism | Reference |
|---|---|---|
| **Risk-based triage / prioritisation** | A transparent 0–100 score from stated factors — CVSS severity, whether the finding is verified, whether it is reachable without authentication, asset criticality, finding age, recurrence — mapped to P1–P4 bands. Every score shows its factors. | `reports/prioritize.py` |
| **False-positive reduction** | Operator-authored suppression rules (by check, path pattern, or fingerprint) applied only to findings a human has not already triaged. Rule-applied decisions are attributed to the rule, never silently to a person. | `reports/suppression.py` |
| **Remediation guidance tailored to the stack** | The detected server/framework/language (from response headers, cookie names and page markers) selects a concrete, reviewed code snippet per finding. No text is generated; snippets are a fixed, auditable library. | `scanner/stack.py`, `reports/fixes.py` |
| **Executive / business-level reporting** | Findings are grouped into business-risk categories with plain-language descriptions, ranked by the same deterministic priority, with SLA dates and coverage caveats. Assembled from templates and the scan's own data. | `reports/executive.py` |
| **API schema inference** | An OpenAPI definition is reconstructed from recorded traffic (HAR) by structural analysis — dominant host, path templating, parameter typing — with secrets and personal-looking values withheld from examples. | `scanner/importers/infer.py` |
| **Remediation / backlog forecasting** | Kaplan–Meier survival analysis over your own triage history projects how the backlog clears and the probability a given finding misses its deadline. A statistical method with a published validation, not a prediction model. | `reports/forecast.py` |
| **Intelligent crawling / form handling** | Realistic field values are chosen from each field's declared type, name, label and constraints so a probe reaches the handler behind a form instead of its validator. Payment, OTP and CAPTCHA fields are never fabricated. | `scanner/formfill.py` |
| **Business-logic testing** | Rules-based checks for numeric tampering (negative/zero price or quantity) and single-use code reuse (a recorded coupon redeemed twice), both destructive-opt-in. | `detection/checks/business_logic.py` |
| **Adaptive payload generation** | When a probe is visibly blocked by an input filter, equivalent spellings of the *same* payload are tried so a real vulnerability behind a lenient filter is not missed. The proof requirement is unchanged, so this only ever improves coverage — it cannot invent a finding. | `detection/payloads/variants.py` |

None of the above requires a model, a GPU, an external API, or any data to leave your
environment.

---

## 3. What we deliberately do **not** provide without an LLM, and why

Honesty about the boundary is part of the governance story. The following would require
a language model, and NovaScan does not ship one, so we do not claim them:

| Not provided | Why it needs a model |
|---|---|
| **Natural-language assistant / chat over findings** | Free-form conversational Q&A is the one capability that genuinely requires an LLM. We do not simulate it. |
| **GPU / AI-accelerator server tier** | There is no model to run, so there is nothing to accelerate. This is a saving, not a gap. |
| **Cloud AI usage allowance / token budget** | No capability calls a hosted AI service, so there is no usage to meter. |
| **Model fine-tuning / customer-specific model training** | There is no model to tune. Customisation is done through rules, policies and suppression — all auditable and all reversible. |

If a conversational assistant is later required, it would be offered as a **separate,
clearly-labelled, optional add-on** with its own data-handling disclosure, never folded
silently into the deterministic core described here. Nothing in this document would
change for a customer who declines it.

---

## 4. Data governance

### 4.1 Where data lives

NovaScan is **self-hosted**. Scan configurations, findings, evidence, reports and the
audit log reside in the database you operate. The vendor has no access path to that data
and the product has no "call home" telemetry.

### 4.2 Every outbound connection, and who initiates it

"No data leaves the client" is a claim worth stating precisely. The complete list of
network egress NovaScan can perform:

| Connection | Direction & purpose | Control | Air-gap behaviour |
|---|---|---|---|
| **Scan traffic** | NovaScan → the target you authorised. The probes themselves. | Every request passes the scope, authorisation and egress gates; none can be bypassed by a check. A host you have not attested to is never contacted. | Works fully; the target is on your network. |
| **Out-of-band (OAST) collaborator** | The *target* → a collaborator URL, for blind SSRF/XXE/SQLi/command-injection proof; NovaScan polls the collaborator for the callback. | Enabled only when you configure `DAST_OAST_BASE_URL`. You may point it at a collaborator you host. | If unset or unreachable, the blind checks are **skipped and declared in the scan's coverage notes** — never silently dropped. |
| **Vulnerability-intelligence feed** | NovaScan → OSV.dev / NVD, to refresh the component-CVE feed. | Seeded from **bundled data** at install; refresh is **off by default** and admin-triggered. | Offline, the bundled feed is used and coverage never shrinks; a failed refresh is recorded, not fatal. |
| **Notifications / SIEM / webhooks** | NovaScan → endpoints **you configure** (your email relay, Slack, SIEM). | Entirely optional and customer-directed. | Only active if you configure them, and only to destinations you choose. |

No item on this list is an AI service, and none sends data to the vendor. An air-gapped
deployment runs the full deterministic feature set; the only reductions are the two
explicitly-declared ones above (no external blind-callback proofs, and a bundled rather
than live CVE feed).

### 4.3 Secrets handling

Evidence is redacted before storage (session cookie values, bearer tokens, private keys
and card-number-shaped strings are masked). HAR import deliberately does **not** turn
captured session cookies or bearer tokens into injectable inputs, so live secrets from a
recorded session are not copied into the scan record. Detail in
[TECHNICAL_DOCUMENTATION.md](TECHNICAL_DOCUMENTATION.md).

---

## 5. The one place "AI" appears: testing *your* AI features

NovaScan does not use AI, but it will **test an AI feature you have built** — a support
chatbot, a "summarise this" or "translate this" endpoint — against the OWASP Top 10 for
LLM Applications. This is a security test of your application, performed with
deterministic oracles, not a model acting on our side:

- **Task hijack / prompt injection (LLM01)** — proven only when the endpoint emits a
  computed word-pair that appears nowhere in the request, confirmed twice with
  different pairs. A chatbot answering a question is never, by itself, a finding.
- **Improper output handling (LLM05)** — proven only when model output assembled from
  spelled-out characters comes back as live, unescaped HTML.
- **System-prompt disclosure (LLM07)** — reported **unverified** for a human to confirm,
  because the signal is phrasing-based.

The oracle is a computed string, an unescaped tag, or a phrase match — no model runs on
NovaScan's side, and the test is bounded (at most five requests per endpoint, once per
scan) so it does not run up cost on a model you pay for.

---

## 6. Assurance summary

| Governance concern | How NovaScan satisfies it |
|---|---|
| **Reproducibility** | Deterministic analysis: identical inputs give identical outputs; any result is re-derivable from the evidence and the stated rule. No model drift between runs or versions. |
| **Explainability** | Every score, suppression, forecast and finding carries its reason and evidence. There is no opaque inference to justify. |
| **Data residency** | Self-hosted; no vendor access; no call-home telemetry; the complete egress list is §4.2. |
| **Air-gap support** | Full deterministic feature set offline; only the two declared reductions in §4.2 apply. |
| **AI supply-chain risk** | None to assess — no model weights, no AI SDK, no hosted-AI dependency in the product. |
| **Auditability** | Configuration and triage actions are written to an audit log; the payload library is versioned; findings require verification before they are reported. |
| **Change control** | Rules, snippets and policies are code and data under version control, reviewable in a diff — not a trained artefact. |

---

## 7. Suggested evaluation-sheet responses

For the "AI-Powered Capabilities" section of a DAST evaluation, the governance-accurate
phrasing is **"rules-based / deterministic"**, not "AI":

- *Capability rows (prioritisation, FP reduction, remediation guidance, reporting, schema
  inference, forecasting, crawling, business logic, payload generation):* **Yes —
  delivered deterministically, no model required** (see §2).
- *AI governance & assurance:* **Yes — fully deterministic, auditable, no data leaves the
  client, air-gap capable** (this document).
- *NL assistant / GPU tier / cloud-AI allowance / model tuning:* **Not provided — these
  require an LLM; see §3 for the rationale.**

---

*Companion documents:*
[TECHNICAL_DOCUMENTATION.md](TECHNICAL_DOCUMENTATION.md) ·
[OPERATIONAL_POLICIES.md](OPERATIONAL_POLICIES.md) ·
[SIZING.md](SIZING.md)
