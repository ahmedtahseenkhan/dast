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

from detection.engine import Finding
from scanner.inputs import InjectableInput, canonical_endpoint

#: A count under this share of the baseline's is a collapse.
COLLAPSE_RATIO = 0.5
#: Below this many baseline pages or inputs, "half" is noise.
_MIN_BASELINE = 4

_PROFILE_RANK = {"light": 0, "deep": 1}

#: The post-scan steps (api/state.py ``_post_pass``) and the ids each one reports. A
#: step that failed tested none of them, so none of them can be fixed by that scan.
POST_PASS_CHECKS: dict[str, tuple[str, ...]] = {
    "session fixation": ("session-fixation",),
    "logout invalidation": ("logout-not-invalidated",),
    "TLS configuration": ("tls-configuration",),
    "HTTP request smuggling": ("http-request-smuggling",),
    "email SPF/DMARC": ("email-spf-missing", "email-spf-weak", "email-dmarc-missing",
                        "email-dmarc-weak"),
    "cloud storage": ("cloud-storage-exposure",),
    "WebSocket security": ("websocket-no-origin-validation", "websocket-cleartext"),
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
    cur_p = _PROFILE_RANK.get(str(current.get("profile") or "deep"), 1)
    base_p = _PROFILE_RANK.get(str(baseline.get("profile") or "deep"), 1)
    if cur_p < base_p:
        out.append("it used the light profile, the baseline scan the deep one")
    if baseline.get("allow_destructive") and not current.get("allow_destructive"):
        out.append("it ran without the destructive checks the baseline scan ran")
    if _result(baseline).get("authenticated") and not _result(current).get("authenticated"):
        out.append("it was not signed in, the baseline scan was")
    cur_t = str(current.get("site_type") or "web")
    base_t = str(baseline.get("site_type") or "web")
    if cur_t != base_t:
        out.append(f"it scanned the target as {_a(cur_t)} target, the baseline scan as "
                   f"{_a(base_t)} one")
    return out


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

    @classmethod
    def of(cls, current: Mapping, current_inputs: Iterable[InjectableInput],
           baseline_inputs: Iterable[InjectableInput]) -> Retest:
        result = _result(current)
        raw = result.get("endpoints_tested")
        endpoints = (frozenset(canonical_endpoint(u) for u in raw)
                     if isinstance(raw, list) else None)
        inputs = _input_keys(current_inputs)
        if endpoints is not None:
            endpoints = endpoints | {k[0] for k in inputs}
        failed: set[str] = set()
        for entry in result.get("post_pass_errors") or []:
            step = str(entry).split(":", 1)[0]
            failed.update(POST_PASS_CHECKS.get(step, ()))
        return cls(endpoints, inputs, _input_keys(baseline_inputs), frozenset(failed))

    def reached(self, f: Finding) -> bool:
        """Did the current scan test the place this (baseline) finding was at?"""
        if f.check_id in self.failed_ids:
            return False
        if self.endpoints is None:
            return True
        parts = urlsplit(f.target_url or "")
        host_root = f"{parts.scheme}://{parts.netloc}/"
        if (parts.path or "/") == "/":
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
