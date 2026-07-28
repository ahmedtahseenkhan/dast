# NovaScan detection benchmark

True-positive / false-positive rates against a labeled corpus of matched **vulnerable** and **safe** endpoints. Each category is scored as a binary classifier over the whole corpus, so a check firing on the wrong class counts as a false positive. The **Youden score** (recall − false-positive rate) is the same summary OWASP Benchmark reports: 1.0 is perfect, 0.0 is guessing.

_Generated 2026-07-28._

| Category | Cases | TP | FN | FP | TN | Recall | FP rate | Precision | Youden |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| command-injection | 24 | 1 | 0 | 0 | 23 | 100.0% | 0.0% | 100.0% | 1.000 |
| css-injection | 24 | 1 | 0 | 0 | 23 | 100.0% | 0.0% | 100.0% | 1.000 |
| mail-injection | 24 | 1 | 0 | 0 | 23 | 100.0% | 0.0% | 100.0% | 1.000 |
| malformed-input | 24 | 1 | 0 | 0 | 23 | 100.0% | 0.0% | 100.0% | 1.000 |
| open-redirect | 24 | 1 | 0 | 0 | 23 | 100.0% | 0.0% | 100.0% | 1.000 |
| path-traversal | 24 | 1 | 0 | 0 | 23 | 100.0% | 0.0% | 100.0% | 1.000 |
| sqli | 24 | 1 | 0 | 0 | 23 | 100.0% | 0.0% | 100.0% | 1.000 |
| ssti | 24 | 1 | 0 | 0 | 23 | 100.0% | 0.0% | 100.0% | 1.000 |
| xss | 24 | 4 | 0 | 0 | 20 | 100.0% | 0.0% | 100.0% | 1.000 |
| **overall** | 216 | 12 | 0 | 0 | 204 | 100.0% | 0.0% | 100.0% | **1.000** |

**Mean Youden score across categories: 1.000**

## Scope of this benchmark

This is a *self-hosted* corpus (`benchmark/`), not the official OWASP Benchmark run — that needs a deployed Benchmark instance and a Maven/Java build. It is structured the same way (labeled cases, per-category confusion matrix), so the official Benchmark can be scored by loading its expected-results file into the same harness; see `benchmark/README.md`. The corpus covers the injection classes the engine targets and reports honest numbers for them — it does not claim coverage of classes it does not test.
