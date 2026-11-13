"""Suppression rules — learning from false-positive verdicts without an LLM.

Triage is already keyed by a finding's fingerprint (check, URL, parameter,
location), so marking ``/article/123?q`` a false positive persists across scans of
that exact URL. It does nothing for ``/article/124?q`` — the same template, the same
check, the same reason it is not a real issue — so on a content site an operator
re-triages the same non-issue once per article, forever.

A **suppression rule** generalises one verdict to the findings that share its
shape. The generalisation is deterministic and visible: identifier-looking path
segments become placeholders (``/article/{id}``, the same templating the crawler
uses to collapse routes, :func:`scanner.inputs.template_url`), and the rule names
exactly which check, host, path pattern and parameter it covers. Nothing is
inferred from the finding's content and nothing is scored; a finding either
matches the pattern or it does not.

Two scopes, chosen by the person writing the rule:

* ``similar`` — same check, same host, same templated path, same parameter. The
  default, and the narrow one: "this check is wrong about this parameter on this
  kind of page".
* ``check_on_host`` — same check anywhere on the host, any parameter. For a check
  that is wrong about the whole site (a header the CDN sets that the scanner does
  not see, a framework's anti-CSRF scheme the heuristic does not recognise).

What a rule does to a matching finding is applied by the caller (see
:meth:`api.state.AppState.apply_suppression_rules`): the finding is *triaged*, not
deleted. It keeps its evidence, appears in reports as false positive / accepted
risk, carries a note naming the rule, and can be reopened by anyone. A rule never
overrides a verdict a person already recorded.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from detection.aggregation import HOST_LEVEL
from scanner.inputs import canonical_endpoint, template_url

#: How broadly a rule generalises its source finding. See the module docstring.
SCOPES = ("similar", "check_on_host")

#: Verdicts a rule may apply. ``fixed``/``confirmed`` are statements about one
#: finding's live state and cannot be generalised to findings nobody has looked at.
RULE_STATUSES = ("false_positive", "accepted_risk")

#: Path pattern meaning "any path on the host" (the ``check_on_host`` scope).
ANY_PATH = "*"


@dataclass(frozen=True)
class RuleShape:
    """The matching part of a suppression rule — what it covers, without the
    bookkeeping (id, author, note) the storage layer adds."""

    check_id: str
    host: str
    path_pattern: str
    #: None means "any parameter".
    param: str | None
    #: None means "any location".
    location: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "host": self.host,
            "path_pattern": self.path_pattern,
            "param": self.param,
            "location": self.location,
        }


def _host(url: str) -> str:
    return (urlsplit(url).netloc or "").lower()


#: A content slug: three or more lowercase words joined by hyphens
#: (``some-article-title``). The crawler's templating keeps these literal — they
#: are real routes to it — but for a rule they are the per-article part of a
#: WordPress/CMS URL, and leaving them literal would make every article need its
#: own rule.
_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+){2,}$")


def path_pattern(url: str) -> str:
    """The templated path of ``url``: query and fragment dropped, identifier-looking
    segments replaced (``/article/123`` → ``/article/{id}``) and content slugs too
    (``/2026/10/some-article-title/`` → ``/{id}/{id}/{slug}/``). Empty path is ``/``."""
    path = urlsplit(template_url(canonical_endpoint(url))).path or "/"
    return "/".join("{slug}" if _SLUG_RE.match(seg) else seg for seg in path.split("/"))


def shape_for(
    check_id: str,
    target_url: str,
    param: str | None,
    location: str | None,
    scope: str = "similar",
) -> RuleShape:
    """The rule a verdict on this finding generalises to, at ``scope``."""
    if scope not in SCOPES:
        raise ValueError(f"unknown suppression scope {scope!r}; expected one of {SCOPES}")
    if scope == "check_on_host":
        return RuleShape(
            check_id=check_id, host=_host(target_url), path_pattern=ANY_PATH,
            param=None, location=None,
        )
    return RuleShape(
        check_id=check_id,
        host=_host(target_url),
        # A host-level finding is about the host, not one kind of page: its target is
        # the host root, and a rule templated from that would match nothing next scan.
        path_pattern=ANY_PATH if check_id in HOST_LEVEL else path_pattern(target_url),
        param=param or None,
        location=location or None,
    )


def _paths_match(pattern: str, finding: Any) -> bool:
    """Whether ``finding`` sits on ``pattern``. A host-level finding lists the pages it
    was seen on; a path-scoped rule (written for one kind of page, before host-level
    reporting) covers it only when *every* page does. Otherwise the condition is still
    present somewhere the rule was never written for. If the list was capped, the
    unlisted pages cannot be checked, so it does not match."""
    evidence = getattr(finding, "evidence", None)
    pages = evidence.get("affected_urls") if isinstance(evidence, dict) else None
    if finding.check_id not in HOST_LEVEL or not isinstance(pages, list) or not pages:
        return path_pattern(finding.target_url) == pattern
    if int(evidence.get("affected_url_count") or len(pages)) > len(pages):
        return False
    return all(path_pattern(str(u)) == pattern for u in pages)


def matches(rule: RuleShape | dict, finding: Any) -> bool:
    """Whether ``finding`` (a :class:`detection.Finding` or anything with the same
    ``check_id``/``target_url``/``param``/``location`` attributes) is covered."""
    r = rule if isinstance(rule, RuleShape) else RuleShape(
        check_id=rule["check_id"], host=rule["host"], path_pattern=rule["path_pattern"],
        param=rule.get("param"), location=rule.get("location"),
    )
    if finding.check_id != r.check_id:
        return False
    if _host(finding.target_url) != r.host:
        return False
    if r.path_pattern != ANY_PATH and not _paths_match(r.path_pattern, finding):
        return False
    if r.param is not None and (finding.param or None) != r.param:
        return False
    return not (r.location is not None and (finding.location or None) != r.location)


def describe(rule: RuleShape | dict) -> str:
    """One line a person can read: what the rule covers."""
    r = rule.to_dict() if isinstance(rule, RuleShape) else rule
    where = (
        f"anywhere on {r['host']}"
        if r["path_pattern"] == ANY_PATH
        else f"{r['host']}{r['path_pattern']}"
    )
    param = f", parameter {r['param']!r}" if r.get("param") else ""
    return f"{r['check_id']} on {where}{param}"


__all__ = [
    "ANY_PATH",
    "RULE_STATUSES",
    "SCOPES",
    "RuleShape",
    "describe",
    "matches",
    "path_pattern",
    "shape_for",
]
