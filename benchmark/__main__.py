"""Run the benchmark and print (or write) the scorecard.

    python -m benchmark                 # print the markdown scorecard
    python -m benchmark -o RESULTS.md   # write it to a file
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from .harness import run_benchmark, serve_target
from .scorecard import render_markdown


async def _main(out_path: str | None) -> int:
    with serve_target() as base:
        scorecard = await run_benchmark(base)
    # A timestamp is passed in rather than read here so the output is reproducible in
    # tests; the CLI stamps the real time.
    from datetime import UTC, datetime

    markdown = render_markdown(scorecard, generated_at=datetime.now(UTC).strftime("%Y-%m-%d"))
    if out_path:
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(markdown)
        print(f"wrote scorecard to {out_path}", file=sys.stderr)
    else:
        print(markdown)
    print(
        f"\nmean Youden score: {scorecard.mean_youden:.3f}",
        file=sys.stderr,
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="benchmark", description=__doc__)
    parser.add_argument("-o", "--output", help="Write the markdown scorecard to this file.")
    args = parser.parse_args()
    return asyncio.run(_main(args.output))


if __name__ == "__main__":
    raise SystemExit(main())
