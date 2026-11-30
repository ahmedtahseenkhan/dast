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
    #: How the harness runs the measured checks against this case, matching the four
    #: check shapes (detection/checks/base.py):
    #:   ``active``  — the active checks inject into ``param``;
    #:   ``passive`` — the passive checks read the page at ``path``;
    #:   ``site``    — the site checks scan the host with ``pages`` as its endpoints;
    #:   ``flow``    — the flow checks run over ``param`` and ``pages`` with two
    #:                 identities (the primary an admin, the second a member).
    kind: str = "active"
    method: str = "GET"
    location: str = "query"  # "query" | "body"
    #: The crawled pages a site/flow check sees, in crawl order; defaults to ``path``.
    pages: tuple[str, ...] = ()
    #: The lowest rating the finding may carry in the *report*, after the scan's
    #: evidence gate (detection.provenance.gate_by_evidence). Empty = not asserted.
    #: Detection alone is not the product: a true blind SQL injection that the report
    #: rates Medium reads as a scanner that is wrong, and the benchmark scored only
    #: "a check fired" until the 2026-11-30 engagement report did exactly that.
    min_rating: str = ""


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
    "ldap-injection": frozenset({"ldap-injection"}),
    "nosql-injection": frozenset({"nosql-injection"}),
    "parameter-pollution": frozenset({"http-parameter-pollution"}),
    "ssrf": frozenset({"ssrf"}),
    "jwt": frozenset({"jwt-signature-not-verified"}),
    "xxe": frozenset({"xxe"}),
    "csrf-missing": frozenset({"missing-csrf-token"}),
    "csrf-static": frozenset({"static-csrf-token"}),
    "idor": frozenset({"idor-bola"}),
    "sqli-oob": frozenset({"sql-injection-oob"}),
    "command-injection-oob": frozenset({"command-injection-oob"}),
    "stored-xss": frozenset({"stored-xss"}),
    "cors": frozenset({"cors-misconfiguration"}),
    "user-enumeration": frozenset({"user-enumeration"}),
    "weak-lockout": frozenset({"weak-lockout"}),
    "password-reset": frozenset({
        "password-reset-enumeration", "password-reset-host-header",
        "password-reset-rate-limit", "password-reset-timing",
        "password-reset-token-quality",
    }),
    "privilege-escalation": frozenset({"vertical-privilege-escalation"}),
}


def _case(name, category, path, param, vulnerable, value="1", **shape):  # type: ignore[no-untyped-def]
    return Case(
        name=name,
        category=category,
        path=path,
        param=param,
        vulnerable=vulnerable,
        example_value=value,
        detects=CATEGORY_CHECKS[category],
        **shape,
    )


def _jwt(sub: str) -> str:
    from .target_access import issue_token

    return issue_token(sub)


# The corpus: matched vulnerable / safe pairs across the injection classes the engine
# targets. Safe cases outnumber-or-match vulnerable ones on purpose — precision is
# only meaningful when there is a real chance to be wrong.
CORPUS: list[Case] = [
    # SQL injection
    _case("sqli-error-based", "sqli", "/sqli/vuln", "id", True, "1", min_rating="high"),
    _case("sqli-parameterised", "sqli", "/sqli/safe", "id", False, "1"),
    # Blind, time-based, on a login username that matches no row (client engagement,
    # 2026-11-28): only a row-independent sleep payload can find it.
    _case("sqli-blind-no-match-login", "sqli", "/sqli/blind/vuln", "user", True, "guest",
          min_rating="high"),
    _case("sqli-blind-parameterised", "sqli", "/sqli/blind/safe", "user", False, "guest"),
    # The same flaw in a POST form field, as a PHP login handler receives it. The
    # reproduction and evidence must carry the form body (the executor dropped it).
    _case("sqli-blind-post-login-form", "sqli", "/sqli/blind-post/vuln", "username", True,
          "guest", method="POST", location="body", min_rating="high"),
    _case("sqli-blind-post-parameterised", "sqli", "/sqli/blind-post/safe", "username", False,
          "guest", method="POST", location="body"),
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
    _case("open-redirect-substring-allowlist", "open-redirect", "/redirect/allowlist-substring",
          "to", True, "https://github.com/acme/app"),
    _case("open-redirect-exact-allowlist", "open-redirect", "/redirect/allowlist-exact", "to",
          False, "https://github.com/acme/app"),
    # CSS injection (in-stylesheet, distinct from XSS break-out)
    _case("css-injection-reflected", "css-injection", "/css/vuln", "theme", True, "blue"),
    _case("css-injection-allowlisted", "css-injection", "/css/safe", "theme", False, "blue"),
    # Mail header injection (CRLF into an email-shaped field)
    _case("mail-injection-crlf", "mail-injection", "/mail/vuln", "email", True, "a@b.com"),
    _case("mail-injection-stripped", "mail-injection", "/mail/safe", "email", False, "a@b.com"),
    # Improper error handling on malformed input
    _case("malformed-unhandled", "malformed-input", "/malformed/vuln", "id", True, "1"),
    _case("malformed-validated", "malformed-input", "/malformed/safe", "id", False, "1"),
    # ---------------------------------------------------------------------------
    # The checks behind the field false positives and the high-severity checks that
    # had no ground truth (detection-coverage plan, 2026-11-28). "precision-*" cases
    # are the shapes that produced false findings on client scans.
    # LDAP injection
    _case("ldap-filter-spliced", "ldap-injection", "/ldap/vuln", "uid", True, "alice"),
    _case("ldap-rfc4515-escaped", "ldap-injection", "/ldap/safe", "uid", False, "alice"),
    _case("precision-ldap-validation-422", "ldap-injection",
          "/ldap/precision/validated/{item_id}", "item_id", False,
          "3f2a9c1e-5b7d-4e8a-9c21-7d4e5f6a8b90", location="path"),
    _case("precision-ldap-unstable-page", "ldap-injection", "/ldap/precision/unstable",
          "ref", False, "INV-1"),
    # NoSQL injection ($where)
    _case("nosql-where-spliced", "nosql-injection", "/nosql/vuln", "user", True, "alice"),
    _case("nosql-equality-query", "nosql-injection", "/nosql/safe", "user", False, "alice"),
    # HTTP parameter pollution
    _case("hpp-server-merge", "parameter-pollution", "/hpp/vuln", "q", True, "shoes"),
    _case("hpp-first-value-wins", "parameter-pollution", "/hpp/safe", "q", False, "shoes"),
    _case("precision-hpp-nextjs-url-echo", "parameter-pollution", "/hpp/precision/url-echo",
          "q", False, "shoes"),
    # SSRF (out-of-band)
    _case("ssrf-link-preview-fetch", "ssrf", "/ssrf/vuln", "url", True, "https://example.com/"),
    _case("ssrf-host-allowlist", "ssrf", "/ssrf/safe", "url", False, "https://example.com/"),
    _case("precision-ssrf-reflect-only", "ssrf", "/ssrf/precision/reflect", "url", False,
          "https://example.com/"),
    # JWT signature verification (token replay)
    _case("jwt-signature-ignored", "jwt", "/jwt/vuln/me", "token", True, _jwt("alice")),
    _case("jwt-signature-verified", "jwt", "/jwt/safe/me", "token", False, _jwt("alice")),
    # XXE (the parser behind a POST body)
    _case("xxe-entities-resolved", "xxe", "/xxe/vuln", "data", True, "x", kind="flow",
          method="POST", location="body"),
    _case("xxe-hardened-parser", "xxe", "/xxe/safe", "data", False, "x", kind="flow",
          method="POST", location="body"),
    # Missing anti-CSRF token (passive read of the form)
    _case("csrf-form-without-token", "csrf-missing", "/csrf/vuln", "", True, kind="passive"),
    _case("csrf-form-with-token", "csrf-missing", "/csrf/safe", "", False, kind="passive"),
    _case("precision-csrf-nextjs-action", "csrf-missing", "/csrf/precision/next-action", "",
          False, kind="passive"),
    _case("precision-csrf-get-form", "csrf-missing", "/csrf/precision/get-search", "", False,
          kind="passive"),
    _case("csrf-password-change-over-get", "csrf-missing", "/csrf/get-password", "", True,
          kind="passive"),
    # Static anti-CSRF token (two fresh sessions)
    _case("csrf-token-global", "csrf-static", "/csrf-token/vuln", "", True, kind="site"),
    _case("csrf-token-per-session", "csrf-static", "/csrf-token/safe", "", False, kind="site"),
    # IDOR / BOLA (two identities)
    _case("idor-any-user-reads-order", "idor", "/idor/vuln/order", "order_id", True, "1001",
          kind="flow"),
    _case("idor-owner-check", "idor", "/idor/safe/order", "order_id", False, "1001",
          kind="flow"),
    _case("precision-idor-public-catalogue", "idor", "/idor/precision/product", "id", False,
          "1001", kind="flow"),
    # Vertical privilege escalation (admin primary, member second identity)
    _case("privesc-admin-unchecked", "privilege-escalation", "/priv/vuln/admin", "", True,
          kind="flow", pages=("/priv/vuln/home", "/priv/vuln/admin")),
    _case("privesc-role-enforced", "privilege-escalation", "/priv/safe/admin", "", False,
          kind="flow", pages=("/priv/safe/home", "/priv/safe/admin")),
    _case("precision-privesc-shared-dashboard", "privilege-escalation",
          "/priv/precision/peer/dashboard", "", False, kind="flow",
          pages=("/priv/precision/peer/home", "/priv/precision/peer/dashboard")),
    _case("precision-privesc-refusal-200", "privilege-escalation",
          "/priv/precision/refuse/admin", "", False, kind="flow",
          pages=("/priv/precision/refuse/home", "/priv/precision/refuse/admin")),
    # ---------------------------------------------------------------------------
    # Second batch (2026-11-28): blind sinks, stored XSS, CORS and the sign-in checks.
    # Blind SQL injection, proven only by an out-of-band call the database makes
    _case("sqli-oob-oracle-utl-http", "sqli-oob", "/oob/sqli/vuln", "name", True, "widget"),
    _case("sqli-oob-bind-variable", "sqli-oob", "/oob/sqli/safe", "name", False, "widget"),
    # Blind command injection in a queued job
    _case("cmdi-oob-queued-shell", "command-injection-oob", "/oob/cmd/vuln", "host", True,
          "localhost"),
    _case("cmdi-oob-argv-exec", "command-injection-oob", "/oob/cmd/safe", "host", False,
          "localhost"),
    # A URL importer fetches what it is pasted: SSRF, and must not be read as blind
    # SQL injection or command injection (their OOB proofs exist to tell them apart).
    _case("ssrf-url-importer", "ssrf", "/import/feed", "source", True,
          "https://example.com/feed.xml"),
    # Stored XSS: the payload goes in through one form and comes out on another page
    _case("stored-xss-guestbook", "stored-xss", "/guestbook/vuln/sign", "message", True,
          "Hello!", kind="flow", method="POST", location="body",
          pages=("/guestbook/vuln",)),
    _case("stored-xss-encoded-output", "stored-xss", "/guestbook/safe/sign", "message", False,
          "Hello!", kind="flow", method="POST", location="body",
          pages=("/guestbook/safe",)),
    # CORS
    _case("cors-reflected-with-credentials", "cors", "/cors/vuln/api/me", "", True,
          kind="site"),
    _case("cors-null-with-credentials", "cors", "/cors/null/api/me", "", True, kind="site"),
    _case("cors-exact-allowlist", "cors", "/cors/safe/api/me", "", False, kind="site"),
    # Username enumeration (every form renders a fresh anti-CSRF token)
    _case("user-enum-distinct-messages", "user-enumeration", "/auth/enum/vuln/login", "",
          True, kind="site"),
    _case("user-enum-generic-message", "user-enumeration", "/auth/enum/safe/login", "",
          False, kind="site"),
    _case("precision-user-enum-echoes-username", "user-enumeration",
          "/auth/enum/precision/echo/login", "", False, kind="site"),
    # Account lockout (the page warns about lockout in its own markup)
    _case("lockout-never-locks", "weak-lockout", "/auth/lockout/vuln/login", "", True,
          kind="site"),
    _case("lockout-429-after-five", "weak-lockout", "/auth/lockout/safe/login", "", False,
          kind="site"),
    _case("precision-lockout-locked-200", "weak-lockout",
          "/auth/lockout/precision/locked-200/login", "", False, kind="site"),
    # Password reset (batch 3, 2026-11-28): one form per case; every form renders a fresh
    # anti-CSRF token. The vulnerable ones also never throttle, which the same check
    # reports too — all of it is the one password-reset category.
    _case("reset-says-which-accounts-exist", "password-reset", "/reset/enum/forgot", "",
          True, kind="site"),
    _case("reset-token-on-the-page-counts-up", "password-reset", "/reset/token/forgot", "",
          True, kind="site"),
    _case("reset-link-built-from-host-header", "password-reset", "/reset/host/forgot", "",
          True, kind="site"),
    _case("reset-generic-and-throttled", "password-reset", "/reset/safe/forgot", "", False,
          kind="site"),
    _case("precision-reset-echoes-the-address", "password-reset", "/reset/echo/forgot", "",
          False, kind="site"),
]


def all_check_ids() -> frozenset[str]:
    ids: set[str] = set()
    for checks in CATEGORY_CHECKS.values():
        ids |= checks
    return frozenset(ids)
