"""Payloads and error signatures for NoSQL, XPath, and LDAP injection."""

from __future__ import annotations

import re


def _sigs(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, re.IGNORECASE) for p in patterns)


# --------------------------------------------------------------------- NoSQL
NOSQL_ERROR_SIGNATURES = _sigs(
    r"MongoError", r"MongoServerError", r"BSONError", r"BSONTypeError",
    r"E11000 duplicate key", r"\$where", r"failed to parse",
    r"SyntaxError:.*unexpected", r"unterminated string",
)
# JS/string-context always-true / always-false pairs (e.g. $where, string concat).
NOSQL_BOOLEAN_PAIRS: tuple[tuple[str, str], ...] = (
    ("' || '1'=='1", "' || '1'=='2"),
    ('" || "a"=="a', '" || "a"=="b'),
    ("' && this.x!='", "' && this.password=='dast_nope"),
)
NOSQL_ERROR_TRIGGER = "'\"{{}}"


# --------------------------------------------------------------------- XPath
XPATH_ERROR_SIGNATURES = _sigs(
    r"XPath", r"xmlXPathEval", r"SimpleXMLElement::xpath",
    r"Expression must evaluate to a node-set", r"MS\.Internal\.Xml",
    r"System\.Xml\.XPath", r"javax\.xml\.xpath", r"unclosed token",
    r"Invalid predicate", r"XPathException",
)
XPATH_BOOLEAN_PAIRS: tuple[tuple[str, str], ...] = (
    ("' or '1'='1", "' or '1'='2"),
    ('" or "1"="1', '" or "1"="2'),
    ("' or 1=1 or 'a'='a", "' or 1=2 or 'a'='b"),
)
XPATH_ERROR_TRIGGER = "'\"]]"


# ---------------------------------------------------------------------- LDAP
LDAP_ERROR_SIGNATURES = _sigs(
    r"javax\.naming\.directory", r"com\.sun\.jndi\.ldap", r"LDAPException",
    r"Invalid DN syntax", r"LDAP: error code \d+", r"supplied argument is not a valid ldap",
    r"ldap_search\(\)", r"AcceptSecurityContext", r"Bad search filter",
)
# A wildcard should broaden the result set; an unmatched filter should narrow it.
LDAP_WILDCARD = "*"
LDAP_FALSE = ")(!(dast=dast))"  # syntactically closes then adds an always-false clause
LDAP_ERROR_TRIGGER = "*()|&'"
