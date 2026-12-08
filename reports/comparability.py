"""Can this scan call a finding from an earlier one fixed? Only where it tested the same thing.

A completed scan that reached 2 pages, diffed against a 26-page baseline, put the
baseline's 75 missing findings under "fixed" (scan-reproducibility V6); a scan run
without destructive checks "fixed" the lockout finding a destructive one had found.
:mod:`reports.completeness` covers a scan that stopped early. This covers one that
finished but tested less than its baseline:

* **Narrower configuration** — passive only, the light profile, no destructive checks,
  not signed in, or the other site type, where the baseline had more: nothing the
  baseline found is called fixed; it is "not re-tested".
* **Coverage** — a missing finding is fixed only if this scan tested its page (and,
  when the baseline tested the finding's input, that input); a host-wide finding, if
  this scan tested anything on that host; a post-scan finding (TLS, mail DNS, …),
  if that step ran without error.
* **Collapse** — pages or inputs fell below half the baseline's. Warned about; for a
  scan recorded before endpoints were kept, it makes the scans not comparable.

Pure and dependency-light: the API's diff and the scan runner's warning read it.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from detection.catalog import (
    NEEDS_DESTRUCTIVE,
    NEEDS_SECOND_IDENTITY,
    POST_SCAN_ENTRIES,
    entry_for_finding,
)
from detection.engine import Finding
from scanner.inputs import InjectableInput, canonical_endpoint

#: A count under this share of the baseline's is a collapse.
COLLAPSE_RATIO = 0.5
#: Below this many baseline pages or inputs, "half" is noise.
_MIN_BASELINE = 4

#: The post-scan steps (api/state.py ``_post_pass``) and the ids each one reports. A
#: step that failed tested none of them, so none of them can be fixed by that scan.
#: Read from the check catalog, plus the coverage comparison, which is no check.
POST_PASS_CHECKS: dict[str, tuple[str, ...]] = {
    **{e.step: e.emits for e in POST_SCAN_ENTRIES},
    "authenticated-coverage comparison": ("auth-coverage-differential",),
}

InputKey = tuple[str, str, str]


def _result(scan: Mapping) -> Mapping:
    return scan.get("result") or {}


def narrower(current: Mapping, baseline: Mapping) -> list[str]:
    """How the current scan's configuration tested less than the baseline's, each as
    a short phrase; empty when it tested at least as much. ``current`` and
    ``baseline`` are scan rows (``Repository.get_scan``)."""
    out: list[str] = []
    if baseline.get("active", True) and not current.get("active", True):
        out.append("it was passive only, the baseline scan was active")
    out.extend(_narrower_policy(current, baseline))
    if (baseline.get("allow_destructive") and not current.get("allow_destructive")
            and not isinstance(_recorded_policy(current).get("checks"), list)):
        # A scan that recorded its checks is judged per finding instead (Retest).
        out.append("it ran without the destructive checks the baseline scan ran")
    if _result(baseline).get("authenticated") and not _result(current).get("authenticated"):
        out.append("it was not signed in, the baseline scan was")
    cur_t = str(current.get("site_type") or "web")
    base_t = str(baseline.get("site_type") or "web")
    if cur_t != base_t:
        out.append(f"it scanned the target as {_a(cur_t)} target, the baseline scan as "
                   f"{_a(base_t)} one")
    return out


def _recorded_policy(scan: Mapping) -> Mapping:
    policy = _result(scan).get("policy")
    return policy if isinstance(policy, Mapping) else {}


def _narrower_policy(current: Mapping, baseline: Mapping) -> list[str]:
    """Checks the baseline's policy ran and the current one's left out. Compared by
    the check ids each scan recorded, so editing or deleting a policy later changes
    nothing; a scan from before policies were recorded is ranked by its profile."""
    cur, base = _recorded_policy(current), _recorded_policy(baseline)
    if isinstance(cur.get("checks"), list):
        # The current scan recorded which checks it ran, so each baseline finding is
        # judged on its own: one whose check ran can be fixed, the rest are "not
        # re-tested" (Retest.reached). Nothing makes the whole scan incomparable.
        return []
    cur_id = str(current.get("profile") or "deep")
    base_id = str(baseline.get("profile") or "deep")
    cur_full = bool(cur.get("full")) if cur else cur_id == "deep"
    base_full = bool(base.get("full")) if base else base_id == "deep"
    if cur_full:
        return []  # the whole catalog is never narrower than anything
    if cur_id == "light" and base_id == "deep" and not cur and not base:
        return ["it used the light profile, the baseline scan the deep one"]
    if base_full:
        return [f"it used the {cur.get('name') or cur_id} policy, the baseline scan "
                "the full one"]
    if cur_id != base_id:
        # Two narrower policies with no record of their checks: their coverage
        # cannot be compared, so neither can call the other's findings fixed.
        return [f"it used the {cur.get('name') or cur_id} policy, the baseline scan "
                f"the {base.get('name') or base_id} policy"]
    return []


def _a(site_type: str) -> str:
    return "an API" if site_type == "api" else "a web"


def collapse(current: Mapping, baseline: Mapping) -> list[str]:
    """Where the current scan reached under half of what the baseline reached."""
    out: list[str] = []
    for key, noun in (("pages_crawled", "pages"), ("injectable_inputs", "inputs")):
        base = int(_result(baseline).get(key) or 0)
        cur = int(_result(current).get(key) or 0)
        if base >= _MIN_BASELINE and cur < base * COLLAPSE_RATIO:
            out.append(f"it reached {cur} of the baseline scan's {base} {noun}")
    return out


def _input_keys(inputs: Iterable[InjectableInput]) -> frozenset[InputKey]:
    return frozenset((canonical_endpoint(i.url), str(i.location), i.name) for i in inputs)


@dataclass(frozen=True)
class Retest:
    """What the current scan tested, for :meth:`reached`. ``endpoints`` is None for a
    scan recorded before endpoints were kept: every page counts as reached."""

    endpoints: frozenset[str] | None
    inputs: frozenset[InputKey]
    baseline_inputs: frozenset[InputKey]
    failed_ids: frozenset[str] = frozenset()
    #: The catalog checks the current scan's policy ran, when it was narrower than
    #: the whole catalog; None for a full or unrecorded policy.
    checks_run: frozenset[str] | None = None
    #: The current scan recorded its policy, so each baseline finding is judged by
    #: its own check: whether the policy ran it and whether its prerequisite (the
    #: destructive opt-in) was there. False for a scan from before policies.
    per_finding: bool = False
    destructive: bool = False
    #: The other accounts (personas) that signed in this time, as (label, level); None
    #: for a scan from before they were recorded, which is judged as it always was.
    identities: frozenset[tuple[str, str]] | None = None
    #: The current scan's policy tried only the first N payloads of each technique:
    #: a finding of a check that honours the limit, not seen again, is not re-tested,
    #: not fixed. Checks that try every payload anyway are judged as usual.
    payload_limited: bool = False
    #: Pages whose inputs a changed-pages-only scan did not attack (unchanged since the
    #: scan it compares with): a finding with a parameter there was not re-tested.
    unchanged_pages: frozenset[str] = frozenset()
    #: False when the scan left out more inputs than it recorded by key: past the
    #: list, a parameter's absence from it proves nothing, so no such finding is fixed.
    left_out_complete: bool = True

    @classmethod
    def of(cls, current: Mapping, current_inputs: Iterable[InjectableInput],
           baseline_inputs: Iterable[InjectableInput]) -> Retest:
        result = _result(current)
        raw = result.get("endpoints_tested")
        endpoints = (frozenset(canonical_endpoint(u) for u in raw)
                     if isinstance(raw, list) else None)
        inputs = _input_keys(current_inputs)
        # Inputs found but left out of the attack (the policy's attack settings, the
        # header budget, route sampling): found is not tested.
        left_out = {tuple(k) for k in result.get("inputs_left_out") or []
                    if isinstance(k, list | tuple) and len(k) == 3}
        inputs = frozenset(k for k in inputs if k not in left_out)
        if endpoints is not None:
            endpoints = endpoints | {k[0] for k in inputs}
        failed: set[str] = set()
        for entry in result.get("post_pass_errors") or []:
            step = str(entry).split(":", 1)[0]
            failed.update(POST_PASS_CHECKS.get(step, ()))
        policy = result.get("policy")
        recorded = isinstance(policy, Mapping) and isinstance(policy.get("checks"), list)
        checks_run = (frozenset(policy["checks"])
                      if recorded and not policy.get("full") else None)
        raw_identities = result.get("identities")
        identities = (frozenset((str(i.get("label")), str(i.get("level")))
                                for i in raw_identities
                                if isinstance(i, Mapping) and i.get("signed_in"))
                      if isinstance(raw_identities, list) else None)
        attack = policy.get("attack") if isinstance(policy, Mapping) else None
        payload_limited = bool(isinstance(attack, Mapping) and attack.get("payload_limit"))
        unchanged = frozenset(canonical_endpoint(str(u))
                              for u in result.get("inputs_unchanged_pages") or [])
        return cls(endpoints, inputs, _input_keys(baseline_inputs), frozenset(failed),
                   checks_run, per_finding=recorded,
                   destructive=bool(current.get("allow_destructive")),
                   identities=identities, payload_limited=payload_limited,
                   unchanged_pages=unchanged,
                   left_out_complete=not result.get("inputs_left_out_overflow"))

    def _accounts_back(self, f: Finding) -> bool:
        """For an access-control finding: did the accounts that found it sign in this
        time? With none of them signed in, the check had nothing to compare and its
        silence says nothing about the finding."""
        if self.identities is None:
            return True
        labels = {label for label, _ in self.identities}
        named = [i.get("label") for i in (f.evidence or {}).get("identities") or []
                 if isinstance(i, Mapping)]
        if named:
            return all(label in labels for label in named)
        if f.check_id == "vertical-privilege-escalation":
            return any(level == "lower" for _, level in self.identities)
        return bool(labels)

    def reached(self, f: Finding) -> bool:
        """Did the current scan run the check that reports this (baseline) finding,
        and test the place it was at?"""
        if f.check_id in self.failed_ids:
            return False
        if self.per_finding:
            entry = entry_for_finding(f.check_id)
            if entry is None:
                return False  # no scan check reports it: nothing re-tested it
            if self.checks_run is not None and entry.id not in self.checks_run:
                return False  # its policy left the check out: not re-tested
            if NEEDS_DESTRUCTIVE in entry.needs and not self.destructive:
                return False  # the check needs the destructive opt-in this scan lacked
        if self.payload_limited:
            entry = entry_for_finding(f.check_id)
            if entry is None or entry.payload_limited:
                return False  # fewer payloads tried: a missing injection is not a fix
        if not self._accounts_back(f):
            entry = entry_for_finding(f.check_id)
            if entry is not None and NEEDS_SECOND_IDENTITY in entry.needs:
                return False  # the accounts that found it did not sign in this time
        if self.endpoints is None:
            return True
        if f.param and (not self.left_out_complete
                        or canonical_endpoint(f.target_url) in self.unchanged_pages):
            return False  # its input was not attacked, or may not have been
        parts = urlsplit(f.target_url or "")
        host_root = f"{parts.scheme}://{parts.netloc}/"
        if (parts.path or "/") == "/" and not f.param:
            # Host-wide (headers, TLS, mail DNS) or the root page: anything on the host.
            return any(e.startswith(host_root) for e in self.endpoints)
        endpoint = canonical_endpoint(f.target_url)
        if endpoint not in self.endpoints:
            return False
        key = (endpoint, str(f.location or ""), f.param or "")
        if f.param and key in self.baseline_inputs:
            return key in self.inputs
        return True


def comparability(current: Mapping, baseline: Mapping | None) -> dict[str, Any]:
    """Why the current scan cannot call baseline findings fixed (``not_comparable``),
    and where its coverage collapsed (``collapsed``), as short phrases."""
    if not baseline:
        return {"not_comparable": [], "collapsed": []}
    not_comparable = narrower(current, baseline)
    collapsed = collapse(current, baseline)
    if collapsed and not isinstance(_result(current).get("endpoints_tested"), list):
        not_comparable = [*not_comparable, *collapsed]
    return {"not_comparable": not_comparable, "collapsed": collapsed}
