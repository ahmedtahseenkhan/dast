"""CSV export of a :class:`ComplianceReport` — one row per control per framework.

For the auditor who wants the control table in a spreadsheet, not a web page.
``csv.writer`` does the quoting, so a finding title containing a comma, quote or
newline can never break a row. Cells are also guarded against formula injection:
a title starting with ``=``, ``+``, ``-`` or ``@`` would otherwise execute when
the file is opened in Excel/Sheets — and titles are attacker-influenced.
"""

from __future__ import annotations

import csv
import io

from .model import ComplianceReport

COLUMNS = (
    "standard",
    "control_id",
    "title",
    "status",
    "finding_count",
    "worst_severity",
    "finding_titles",
    "not_assessed_reason",
)

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: object) -> str:
    text = "" if value is None else str(value)
    if text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def to_csv(report: ComplianceReport) -> str:
    """The control table as CSV text (header row first, ``\\r\\n`` line endings as
    RFC 4180 specifies)."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(COLUMNS)
    for sr in report.standards:
        for cr in sr.controls:
            titles = list(dict.fromkeys(f.title for f in cr.findings))
            writer.writerow(
                [
                    _cell(sr.standard.name),
                    _cell(cr.control.id),
                    _cell(cr.control.title),
                    _cell(str(cr.status)),
                    len(cr.findings),
                    _cell(str(cr.worst_severity) if cr.worst_severity else ""),
                    _cell("; ".join(titles)),
                    _cell(" | ".join(cr.not_assessed_reasons)),
                ]
            )
    return buf.getvalue()
