"""Render a Scorecard as a human-readable markdown report.

The numbers are deliberately unspun: recall and false-positive rate side by side, per
category and overall, plus the Youden score OWASP Benchmark uses. A tool that finds
everything by flagging everything scores 0.0 here, which is the point.
"""

from __future__ import annotations

from .harness import Scorecard


def _pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def render_markdown(scorecard: Scorecard, *, generated_at: str = "") -> str:
    totals = scorecard.totals
    lines: list[str] = []
    lines.append("# NovaScan detection benchmark")
    lines.append("")
    lines.append(
        "True-positive / false-positive rates against a labeled corpus of matched "
        "**vulnerable** and **safe** endpoints. Each category is scored as a binary "
        "classifier over the whole corpus, so a check firing on the wrong class counts "
        "as a false positive. The **Youden score** (recall − false-positive rate) is "
        "the same summary OWASP Benchmark reports: 1.0 is perfect, 0.0 is guessing."
    )
    if generated_at:
        lines.append("")
        lines.append(f"_Generated {generated_at}._")
    lines.append("")
    lines.append("| Category | Cases | TP | FN | FP | TN | Recall | FP rate | Precision | Youden |")
    lines.append("|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|")
    for c in scorecard.per_category:
        cases = c.tp + c.fn + c.fp + c.tn
        lines.append(
            f"| {c.category} | {cases} | {c.tp} | {c.fn} | {c.fp} | {c.tn} | "
            f"{_pct(c.recall)} | {_pct(c.fpr)} | {_pct(c.precision)} | {c.youden:.3f} |"
        )
    cases = totals.tp + totals.fn + totals.fp + totals.tn
    lines.append(
        f"| **overall** | {cases} | {totals.tp} | {totals.fn} | {totals.fp} | {totals.tn} | "
        f"{_pct(totals.recall)} | {_pct(totals.fpr)} | {_pct(totals.precision)} | "
        f"**{scorecard.mean_youden:.3f}** |"
    )
    lines.append("")
    lines.append(f"**Mean Youden score across categories: {scorecard.mean_youden:.3f}**")
    lines.append("")
    lines.append("## Scope of this benchmark")
    lines.append("")
    lines.append(
        "This is a *self-hosted* corpus (`benchmark/`), not the official OWASP "
        "Benchmark run — that needs a deployed Benchmark instance and a Maven/Java "
        "build. It is structured the same way (labeled cases, per-category "
        "confusion matrix), so the official Benchmark can be scored by loading its "
        "expected-results file into the same harness; see `benchmark/README.md`. The "
        "corpus covers the injection classes the engine targets and reports honest "
        "numbers for them — it does not claim coverage of classes it does not test."
    )
    lines.append("")
    return "\n".join(lines)
