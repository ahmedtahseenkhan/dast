"""The labeled benchmark corpus and its scoring vocabulary.

Each :class:`Case` is one endpoint with a ground-truth label: is it genuinely
vulnerable, and to what class. The harness runs the scanner against every case and
compares what it reported to this label, exactly as the OWASP Benchmark scores a tool
against its ``expectedresults`` file.

Adding coverage is data, not code: append cases here (and the matching endpoints in
``target.py``). Pointing the harness at the *official* OWASP Benchmark is the same
shape — a different loader that reads its expected-results CSV into ``Case`` objects
against a deployed Benchmark instance; see ``benchmark/README.md``.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Case:
    name: str
    category: str  # the vulnerability class, e.g. "sqli", "xss"
    path: str  # endpoint path on the benchmark target
    param: str  # the injectable parameter
    vulnerable: bool  # ground truth: is this endpoint actually exploitable?
    example_value: str = "1"
    #: The check_ids that legitimately detect this category. A finding from any of
    #: these on this case's parameter is treated as a positive for the category.
    detects: frozenset[str] = field(default_factory=frozenset)


# Category → the check_ids that count as a correct detection for it. Kept explicit so
# a finding from an unrelated check on a case is a false positive, not a lucky hit.
CATEGORY_CHECKS: dict[str, frozenset[str]] = {
    "sqli": frozenset({"sql-injection"}),
    "xss": frozenset({"reflected-xss"}),
    "path-traversal": frozenset({"path-traversal"}),
    "command-injection": frozenset({"command-injection"}),
    "ssti": frozenset({"ssti"}),
    "open-redirect": frozenset({"open-redirect"}),
    "css-injection": frozenset({"css-injection"}),
    "mail-injection": frozenset({"mail-header-injection"}),
    "malformed-input": frozenset({"malformed-input-handling"}),
}


def _case(name, category, path, param, vulnerable, value="1"):  # type: ignore[no-untyped-def]
    return Case(
        name=name,
        category=category,
        path=path,
        param=param,
        vulnerable=vulnerable,
        example_value=value,
        detects=CATEGORY_CHECKS[category],
    )


# The corpus: matched vulnerable / safe pairs across the injection classes the engine
# targets. Safe cases outnumber-or-match vulnerable ones on purpose — precision is
# only meaningful when there is a real chance to be wrong.
CORPUS: list[Case] = [
    # SQL injection
    _case("sqli-error-based", "sqli", "/sqli/vuln", "id", True, "1"),
    _case("sqli-parameterised", "sqli", "/sqli/safe", "id", False, "1"),
    # Reflected XSS across contexts (the S2 coverage) — vulnerable and encoded pairs
    _case("xss-html-context", "xss", "/xss/html/vuln", "q", True, "hello"),
    _case("xss-html-encoded", "xss", "/xss/html/safe", "q", False, "hello"),
    _case("xss-attribute-context", "xss", "/xss/attr/vuln", "q", True, "hello"),
    _case("xss-attribute-encoded", "xss", "/xss/attr/safe", "q", False, "hello"),
    _case("xss-js-string-context", "xss", "/xss/js/vuln", "q", True, "hello"),
    _case("xss-js-string-encoded", "xss", "/xss/js/safe", "q", False, "hello"),
    _case("xss-incomplete-filter", "xss", "/xss/filter/vuln", "q", True, "hello"),
    _case("xss-brackets-stripped", "xss", "/xss/filter/safe", "q", False, "hello"),
    # Path traversal
    _case("traversal-etc-passwd", "path-traversal", "/path/vuln", "file", True, "readme.txt"),
    _case("traversal-canonicalised", "path-traversal", "/path/safe", "file", False, "readme.txt"),
    # OS command injection
    _case("cmdi-shell-eval", "command-injection", "/cmd/vuln", "host", True, "localhost"),
    _case("cmdi-allowlisted", "command-injection", "/cmd/safe", "host", False, "localhost"),
    # Server-side template injection
    _case("ssti-expression-eval", "ssti", "/ssti/vuln", "name", True, "Guest"),
    _case("ssti-escaped", "ssti", "/ssti/safe", "name", False, "Guest"),
    # Open redirect
    _case("open-redirect-arbitrary", "open-redirect", "/redirect/vuln", "url", True, "/home"),
    _case("open-redirect-relative-only", "open-redirect", "/redirect/safe", "url", False, "/home"),
    # CSS injection (in-stylesheet, distinct from XSS break-out)
    _case("css-injection-reflected", "css-injection", "/css/vuln", "theme", True, "blue"),
    _case("css-injection-allowlisted", "css-injection", "/css/safe", "theme", False, "blue"),
    # Mail header injection (CRLF into an email-shaped field)
    _case("mail-injection-crlf", "mail-injection", "/mail/vuln", "email", True, "a@b.com"),
    _case("mail-injection-stripped", "mail-injection", "/mail/safe", "email", False, "a@b.com"),
    # Improper error handling on malformed input
    _case("malformed-unhandled", "malformed-input", "/malformed/vuln", "id", True, "1"),
    _case("malformed-validated", "malformed-input", "/malformed/safe", "id", False, "1"),
]


def all_check_ids() -> frozenset[str]:
    ids: set[str] = set()
    for checks in CATEGORY_CHECKS.values():
        ids |= checks
    return frozenset(ids)
