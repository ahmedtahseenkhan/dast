"""``dast-scan infer-openapi`` — describe the API in a HAR capture as OpenAPI 3.

Offline: reads a file, writes a document, touches no network and needs no server.
Useful where an API has no specification — record a HAR while using the feature,
infer a spec from it, review it, and hand it to a scan (``--api-definition``) or a
pipeline. See :mod:`scanner.importers.infer` for what is inferred and what is
withheld.

Exit codes: 0 written; 2 usage error or unreadable input; 3 nothing to describe.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from scanner.importers import detect_format, infer_openapi
from scanner.importers.infer import to_yaml


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dast-scan infer-openapi",
        description="Infer an OpenAPI 3 document from a HAR capture (offline).",
    )
    p.add_argument("har", help="The HAR file (browser devtools → Network → Save all as HAR).")
    p.add_argument("-o", "--output", default="-",
                   help="Where to write the document (default: stdout).")
    p.add_argument("--format", choices=("yaml", "json"), default=None,
                   help="Output format (default: from the --output extension, else yaml).")
    p.add_argument("--base-url", default="",
                   help="The API's base URL; its host narrows the capture and becomes the "
                        "server. Default: the host most requests went to.")
    p.add_argument("--host", action="append", default=[],
                   help="Describe requests to this host only (repeatable).")
    p.add_argument("--title", default="", help="The document's info.title.")
    return p


def infer_main(argv: list[str]) -> int:
    opts = build_parser().parse_args(argv)
    try:
        content = Path(opts.har).read_text(encoding="utf-8-sig")
    except OSError as exc:
        print(f"error: cannot read {opts.har}: {exc.strerror or exc}", file=sys.stderr)
        return 2
    if detect_format(content) != "har":
        print(f"error: {opts.har} is not a HAR capture", file=sys.stderr)
        return 2
    result = infer_openapi(
        content,
        base_url=opts.base_url or None,
        include_hosts={h.lower() for h in opts.host} or None,
        title=opts.title or None,
    )
    for warning in result.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if not result.operations:
        return 3
    fmt = opts.format or ("json" if str(opts.output).endswith(".json") else "yaml")
    text = (
        json.dumps(result.spec, indent=2, ensure_ascii=False) + "\n"
        if fmt == "json" else to_yaml(result.spec)
    )
    if opts.output == "-":
        sys.stdout.write(text)
    else:
        Path(opts.output).write_text(text, encoding="utf-8")
    skipped = ", ".join(f"{n} {why}" for why, n in sorted(result.skipped.items())) or "none"
    print(
        f"inferred {result.operations} operation(s) from {result.samples} request(s); "
        f"skipped: {skipped}",
        file=sys.stderr,
    )
    return 0
