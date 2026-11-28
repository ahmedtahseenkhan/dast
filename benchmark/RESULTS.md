# NovaScan detection benchmark

True-positive / false-positive rates against a labeled corpus of matched **vulnerable** and **safe** endpoints. Each category is scored as a binary classifier over the whole corpus, so a check firing on the wrong class counts as a false positive. The **Youden score** (recall − false-positive rate) is the same summary OWASP Benchmark reports: 1.0 is perfect, 0.0 is guessing.

_Generated 2026-11-28._

| Category | Cases | TP | FN | FP | TN | Recall | FP rate | Precision | Youden |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| command-injection | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| command-injection-oob | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| cors | 79 | 2 | 0 | 0 | 77 | 100.0% | 0.0% | 100.0% | 1.000 |
| csrf-missing | 79 | 2 | 0 | 0 | 77 | 100.0% | 0.0% | 100.0% | 1.000 |
| csrf-static | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| css-injection | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| idor | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| jwt | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| ldap-injection | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| mail-injection | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| malformed-input | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| nosql-injection | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| open-redirect | 79 | 2 | 0 | 0 | 77 | 100.0% | 0.0% | 100.0% | 1.000 |
| parameter-pollution | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| password-reset | 79 | 3 | 0 | 0 | 76 | 100.0% | 0.0% | 100.0% | 1.000 |
| path-traversal | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| privilege-escalation | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| sqli | 79 | 2 | 0 | 0 | 77 | 100.0% | 0.0% | 100.0% | 1.000 |
| sqli-oob | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| ssrf | 79 | 2 | 0 | 0 | 77 | 100.0% | 0.0% | 100.0% | 1.000 |
| ssti | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| stored-xss | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| user-enumeration | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| weak-lockout | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| xss | 79 | 4 | 0 | 0 | 75 | 100.0% | 0.0% | 100.0% | 1.000 |
| xxe | 79 | 1 | 0 | 0 | 78 | 100.0% | 0.0% | 100.0% | 1.000 |
| **overall** | 2054 | 36 | 0 | 0 | 2018 | 100.0% | 0.0% | 100.0% | **1.000** |

**Mean Youden score across categories: 1.000**

## Scope of this benchmark

This is a *self-hosted* corpus (`benchmark/`), not the official OWASP Benchmark run — that needs a deployed Benchmark instance and a Maven/Java build. It is structured the same way (labeled cases, per-category confusion matrix), so the official Benchmark can be scored by loading its expected-results file into the same harness; see `benchmark/README.md`. The corpus covers the injection classes the engine targets and reports honest numbers for them — it does not claim coverage of classes it does not test.
