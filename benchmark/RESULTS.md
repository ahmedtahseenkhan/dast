# NovaScan detection benchmark

True-positive / false-positive rates against a labeled corpus of matched **vulnerable** and **safe** endpoints. Each category is scored as a binary classifier over the whole corpus, so a check firing on the wrong class counts as a false positive. The **Youden score** (recall − false-positive rate) is the same summary OWASP Benchmark reports: 1.0 is perfect, 0.0 is guessing.

_Generated 2026-11-30._

| Category | Cases | TP | FN | FP | TN | Recall | FP rate | Precision | Youden |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| command-injection | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| command-injection-oob | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| cors | 81 | 2 | 0 | 0 | 79 | 100.0% | 0.0% | 100.0% | 1.000 |
| csrf-missing | 81 | 2 | 0 | 0 | 79 | 100.0% | 0.0% | 100.0% | 1.000 |
| csrf-static | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| css-injection | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| idor | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| jwt | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| ldap-injection | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| mail-injection | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| malformed-input | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| nosql-injection | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| open-redirect | 81 | 2 | 0 | 0 | 79 | 100.0% | 0.0% | 100.0% | 1.000 |
| parameter-pollution | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| password-reset | 81 | 3 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| path-traversal | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| privilege-escalation | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| sqli | 81 | 3 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| sqli-oob | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| ssrf | 81 | 2 | 0 | 0 | 79 | 100.0% | 0.0% | 100.0% | 1.000 |
| ssti | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| stored-xss | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| user-enumeration | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| weak-lockout | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| xss | 81 | 4 | 0 | 0 | 77 | 100.0% | 0.0% | 100.0% | 1.000 |
| xxe | 81 | 1 | 0 | 0 | 80 | 100.0% | 0.0% | 100.0% | 1.000 |
| **overall** | 2106 | 37 | 0 | 0 | 2069 | 100.0% | 0.0% | 100.0% | **1.000** |

**Mean Youden score across categories: 1.000**

## Report quality

| Measure | Result |
|---|--:|
| True positives with an asserted minimum rating | 3 |
| ...rated below it after the evidence gate | 0 |
| Write findings whose reproduction command carries the body | 2 of 2 |

Both must be clean: a true positive rated below what its evidence supports reads as a scanner that is wrong, and a reproduction command with no body does not reproduce.

## Scope of this benchmark

This is a *self-hosted* corpus (`benchmark/`), not the official OWASP Benchmark run — that needs a deployed Benchmark instance and a Maven/Java build. It is structured the same way (labeled cases, per-category confusion matrix), so the official Benchmark can be scored by loading its expected-results file into the same harness; see `benchmark/README.md`. The corpus covers the injection classes the engine targets and reports honest numbers for them — it does not claim coverage of classes it does not test.
