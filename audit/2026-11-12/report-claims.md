# Audit: statements, numbers and mappings in the reports

Scope: reports/ (html, pdf, executive, json, sarif, junit, diff, prioritize, forecast,
trends, fixes, reproduction, references, compliance/*, model), detection/references.py,
detection/stride.py, report assembly in api/main.py, and the UI's own counts. Read-only.

Method: every claim marked *rendered* was reproduced by building a synthetic scan in
process and rendering it (26 pages × security-headers + X-XSS, one each of: coverage
note, deprecated TLS, untrusted cert, DMARC, security.txt, malformed-input 520,
time-based SQLi, authorization-bypass, vertical-privilege-escalation, "possible"
smuggling; stopped on the time limit; authorization re-granted 3.5 h after the scan
started → 62 instances in 12 groups). The script and its outputs were kept in the session
scratchpad.

44 defective claims (R1–R44) plus the mapping tables below.

## Most damaging, ranked

1. **R16** Compliance says "A01 Broken Access Control: No issues observed" while
   authorization-bypass and vertical-privilege-escalation were found *(rendered)*.
   CWE-284 / CWE-269 map to no framework (*verified directly: mappings.py:135*).
2. **R32** The "audit attestation" / "Proof of testing" shows the authorization current
   at render time; a re-grant overwrites the old one, so the attestation can post-date
   the test (NexusLine: granted 20:50 for a scan started 17:19).
3. **R1** Instances are counted as findings in totals, donut, posture, compliance, JUnit
   and email (82) while the list shows grouped findings (6).
4. **R33** The diff still says "fixed" whenever the current scan did not re-test the
   finding for reasons other than `stop_reason`: page-budget truncation, WAF, lost
   session, the 26→2-page SPA run, a lighter profile, an unauthenticated scan against an
   authenticated baseline.
5. **R17/R15** Info items and the coverage note create compliance gaps; the HTML panel
   and compliance.html disagree for the same scan.
6. **R9** The executive headline can lead with an Info item ("led by missing defensive
   hardening (GET /.well-known/security.txt)") because priority is CVSS-driven.
7. **R27** MITRE techniques are chosen by check_id substring (coverage note → T1110 Brute
   Force; X-XSS absence → T1059/T1189/T1539); 87 of 120 ids fall to T1595/T1592.
8. **R20** "CVSS rates this class … the assessed Risk Level for this instance": nothing is
   assessed per instance; vectors are class presets. SARIF security-severity uses them,
   so GitHub shows the coverage note as Medium and a 0.4-confidence "potential" reset
   poisoning as Critical.
9. **R5/R6** "96% carry reproducible, verified evidence" counts header absences;
   TLS/DNS/session-fixation/logout findings are never verified; an empty report shows
   "Verified 100%".
10. **R2** The dominant-category patch made this session counts `_expand` units, so it can
    print "A05 (186)" on a 62-finding report *(rendered; the patch is wrong)*.
11. **R23** "…weakness was confirmed" printed for "Possible"/"Potential" findings, coverage
    notes and "not a risk" items.
12. **R36/R18** A stopped or failed scan with zero findings reads "Clean", compliance "No
    gaps observed", JUnit green; a light profile counts as an assessed active scan.
13. **R10** Executive impact text: coverage note → "users could see or change records";
    "possible" smuggling → "remote code execution".
14. **R25** "Expected: HTTP 520, with the evidence shown above present in the response"
    printed for timing, differential and CDN-error proofs.
15. **R31** "Inputs tested 153" counts discovered inputs, including synthesized header
    inputs that are dropped past 10 endpoints and never tested.

## All rows

| # | where | surfaces | class | claim → why it's false |
|---|---|---|---|---|
| R1 | model.py:73-78; html_report.py:553-576, 688, 519, 1346 | html pdf exec json junit ui email | aggregation | "82 finding(s)" counts per-page instances (orchestrator.py:415-430; dedup key includes URL) while the list counts groups |
| R2 | html_report.py:348-378 → 696-699, 603-609 | html pdf | number | dominant category / "failed control areas" count `_expand` units (one security-headers finding = one unit per missing header); the four charts use three different units with no note |
| R3 | html_report.py:381-391 | html | wording | CWE bar label is the first title seen (CWE-200 labelled "Authenticated scan reached…" also counts security.txt, robots, banner) |
| R4 | html_report.py:766-775, 1012-1034 | html | aggregation | a "×26 instances" card shows only the representative's evidence, confidence, verified flag and CVSS; pages missing different headers merge |
| R5 | html_report.py:700-701, 555-564, 1016; executive.py:398-407; prioritize.py:123-128 | html exec ui | wording | verified share counts instances; verified=True for absences without a transaction; api/state.py producers never set verified |
| R6 | html_report.py:556 | html | number | `vpct = 100` when total = 0 |
| R7 | html_report.py:524-550, 692-694 | html exec | aggregation | "aggregated risk posture" is max severity with a constant meter position; one 0.6-confidence "possible" finding sets High; triaged FPs included |
| R8 | executive.py:313-314 vs 378-383 | exec | wording | "No issues confirmed" next to "28 lower-risk issues remain"; posture words differ from the HTML ("Elevated" vs "Moderate") |
| R9 | executive.py:366-377, 330-363; prioritize.py:93-128 | exec json issues | mapping | lead/priority is CVSS×6.5: Info security.txt (5.3, verified) scores 39.5, High smuggling (7.5, unverified) 39.0 |
| R10 | executive.py:115-165 | exec | mapping | impact categories: coverage note → broken access control; smuggling → RCE; dns-rebinding → SSRF; CORS 7.4 → "usually quick to fix" |
| R11 | executive.py:378-383 | exec | wording | "mostly email spoofing" when email is 1 of 27; categories sorted by worst severity, not count |
| R12 | executive.py:607-610 | exec | wording | "every number here appears in the technical report" — exec drops triaged-closed findings, HTML ignores triage |
| R13 | html_report.py:1269-1299; compliance/model.py:277; sarif:75; junit:50 | html compliance sarif junit | stale data | false-positive, accepted and auto-suppressed findings still drive totals, posture, gaps, SARIF, JUnit |
| R14 | executive.py:447, 577; html_report.py:1288 | exec html | wording | "OWASP Top 10 categories affected" includes Info items, the coverage note, and API6:2023 / LLM01:2025 labels |
| R15 | html_report.py:579-610 | html pdf | mapping | PCI/ASVS fail on any Medium+ citing "6.2.4" even for deprecated TLS (4.2.1); GDPR fails on any CWE-200 (security.txt, coverage note, banner) |
| R16 | compliance/mappings.py:135, 161; model.py:229-238 | compliance | mapping | emitted CWEs mapped nowhere: 93, 269, 284, 295, 330, 345, 388, 521, 525, 640, 650, 798, 922, 1059, 1427; OWASP Top 10 misses 94, 98, 306, 915, 200, 213 |
| R17 | mappings.py:147-153, 202, 276-279, 338 | compliance | mapping | no severity/kind floor: CWE-200 notes → PCI 3.1, SOC2 CC6.7, GDPR 32(1)(b), API3 gaps; X-XSS absence → PCI 2.2, HIPAA, SOC2 CC7.1, GDPR 32(1)(d) |
| R18 | compliance/model.py:80-133 | compliance | wording | `stop_reason` and `profile` ignored: stopped scan reads "no control gaps"; light profile counts as an active assessment |
| R19 | compliance/html_report.py:420; json_report.py:43-46 | compliance | stale data | "Proof of testing" over the render-time authorization (R32) |
| R20 | html_report.py:943-969, 1032; sarif_report.py:107-111 | html sarif | number/wording | "assessed for this instance" — severity is a check constant; CVSS is a class preset stamped by `_scored` |
| R21 | html_report.py:1245-1249 | html pdf | wording | footer "see the scoring note above" — no scoring note exists |
| R22 | prioritize.py:96-101; json_report.py:76-77 | exec ui | wording | NO_IMPACT 0.0 called "(unscored)"; "CVSS 6.1 (low)" pairs score with the severity word |
| R23 | html_report.py:808-821 | html | wording | "weakness was confirmed" for Possible/Potential/notes/"not a risk"; DNS/TLS described "on GET https://…" |
| R24 | html_report.py:858-882 (patch); reproduction.py:102-106 | html | wording | the new "Observed directly from …" text is keyed on `location` only: password-reset-host-header, lockout/rate-limit/OTP bursts get "observed directly"; "transport" reads "a TLS handshake" for insecure-transport, access-by-ip, smuggling |
| R25 | reproduction.py:123-126 | html json sarif | wording | "Expected: HTTP N with the evidence present" wrong for time-based, differential and CDN-error proofs |
| R26 | html_report.py:910-918 | html | wording | "Vulnerability exploitation" heading over a robots.txt GET |
| R27 | html_report.py:55-95, 435-440 | html pdf | mapping | MITRE by check_id substring (see MAPPINGS) |
| R28 | detection/stride.py:69-137 | html json sarif | mapping | STRIDE "Not determined" for 327, 295, 306, 384, 330, 346, 444, 837, 1427, 1059; shared-CWE mislabels |
| R29 | mass_assignment.py; state.py:2790; server_config.py:257; security_headers.py:89 | all | mapping | mass assignment labelled API6:2023 (that is Sensitive Business Flows; should be API3); coverage note A01; security.txt CWE-200; insecure-cookie CWE-614 when only HttpOnly/SameSite missing |
| R30 | html_report.py:1043, 1066; api/main.py:2395-2402 | html | markup | duplicate HTML ids (card and its own instance row); diff/compliance links land on rows; campaign reports duplicate ids and double-count |
| R31 | html_report.py:566-569, 1152-1159; executive.py:386-397; ScanDetail.tsx:213, 222; state.py:3289-3293 | html exec ui | number | "inputs tested" = discovered incl. untested header inputs; "pages tested" = pages fetched; "requests sent" excludes crawl and side probes |
| R32 | api/main.py:534-542, 2412-2425; cli/main.py:393-401 | html pdf json compliance | stale data | authorization and scope rules read at render time; grants upserted per host; CLI shows every target's grants |
| R33 | diff.py:195-196; state.py:1912-1914, 1966-1982 | html exec json ui email | wording | "fixed" when not re-tested (see ranked #4); baseline matched on target only |
| R34 | executive.py:417-428; ScanDetail.tsx:585-590, 611, 627 | exec ui email | wording | "Nothing changed since the previous scan" printed with not_retested > 0 |
| R35 | diff.py:191, 305; state.py:1900-1908; orchestrator.py:454-460 | diff | wording | `known`/regressed and same-scan dedup still use the raw URL; "every finding is reported as new" can coexist with regressed |
| R36 | html_report.py:681-687, 1110-1123, 550; junit_report.py:56-70 | html junit | wording | stopped/failed scans with 0 findings read "completed … no verified vulnerabilities", "Clean"; banner keys only on stop_reason; JUnit passes |
| R37 | html_report.py:1117-1122 | html | wording | "Findings below are genuine" vouches for unverified findings and notes |
| R38 | html_report.py:663-678 | html | wording | "These checks did not run" heads warnings that are not checks |
| R39 | sarif_report.py:78-92 | sarif | wording | rule title/help from the first finding per check_id (Info "bucket exists" under "publicly listable bucket") |
| R40 | junit_report.py:49-66 | junit | aggregation | every instance is a failure, Info and notes included (62 failures for 12 issues) |
| R41 | trends.py:52, 193 | ui | aggregation | FIXED_STATUSES includes false_positive |
| R42 | html_report.py:425-432 | html | wording | type-filter label is the first title per check_id |
| R43 | mobile_report.py:128 | mobile | wording | "MASVS coverage" is only a list of findings |
| R44 | pdf_report.py | pdf | markup | interactive filters panel printed into the PDF |

## MAPPINGS — rows judged wrong

### MITRE ATT&CK (`_MITRE`; default T1595 + T1592)

| finding | mapped | should be |
|---|---|---|
| auth-coverage-differential | T1110 / T1212 ("auth" substring) | none (a note) |
| authorization-bypass, api-auth-not-enforced | T1110 / T1212 | T1190 (T1078) |
| missing-x-xss-protection | T1059 / T1189 / T1539 ("xss") | none |
| xpath-injection | T1083 / T1005 ("path") | T1190 / T1213 |
| mail-header-injection | T1592 ("header") | T1566 / T1190 |
| password-reset-host-header | T1592 | T1598, T1078 |
| host-header-validation, security-headers, legacy-headers | T1592 | none |
| access-by-ip | T1078 / T1548 | none or T1090 |
| default-credentials | default | T1078.001 |
| weak-lockout, otp-no-rate-limit, password-reset-rate-limit, weak-password-policy | default | T1110 |
| jwt-* | default | T1606 |
| php/js-code-injection | default | T1059 + T1190 |
| remote-file-inclusion | default | T1190 / T1105 |
| file-upload | default | T1505.003 |
| deserialization, graphql-injection, ldap-injection, known-vulnerable-component, smuggling | default | T1190 |
| vertical-privilege-escalation | default | T1068 / T1548 + T1078 |
| tls-*, insecure-transport, websocket-cleartext | default | T1557 / T1040 |
| session-fixation, logout-not-invalidated, session-token-* | default | T1550.004 / T1539 |
| subdomain-takeover | default | T1584.001 |
| public cloud bucket | default | T1530 |
| email-* | default | T1566 / T1656 |
| rate-limit, page-size, graphql-depth | default | T1499 |
| secret-in-url, client storage | default | T1552 |
| missing-sri | default | T1195.002 |
| security.txt, robots | default | none |
| ssrf | T1090 / T1135 | T1190 + T1552.005 / T1046 |
| cors | T1539 | T1213 or none |

Dead keys: `sqli` and `traversal` can never match.

### STRIDE

- Add: 327 → I,T · 295 → S,I,T · 306 → S,E · 384 → S,E · 330 → S · 346 → S,T · 444 → T,S ·
  837 → T · 1427 → T.
- CWE-16 email and subdomain takeover → S. CWE-200 security.txt / coverage note → none.
  CWE-693 X-XSS → none. CWE-388 with a 5xx signal → D or none. CWE-1035 → from the CVE.

### Compliance

- Add 284, 269 (and 650) to `_ACCESS_CONTROL` and API5. Add 94, 98 to A03 and API10.
  API3 = {213, 915}, not {200, 598}. Add 295 to `_CRYPTO_TRANSIT`. Add 521, 640, 330 to
  `_AUTH`. Add 93 to `_INJECTION`. Add 922, 525 to `_INFO_EXPOSURE`.
- Exclude Info findings and notes from gaps.
- HIPAA 164.312(e)(1): drop CORS, clickjacking, host trust (not transmission security).
- PCI "6.4.2 request forgery": wrong control text (6.4.2 is the WAF requirement).
- GDPR 32(1)(d) "testing process": a missing header is not evidence of a missing process.
- Compliance OWASP table disagrees with the findings' own labels and with OWASP 2021:
  611 → A05 (not A03), 614 → A05, 942 → A05, 1021/209/444 → A04.
- Derive the HTML compliance panel from `build_compliance_report` so the two agree.
