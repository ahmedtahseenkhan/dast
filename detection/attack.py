"""Which discovered inputs the active pass attacks: a scan policy's attack settings.

Every setting defaults to full coverage. A policy may narrow what is attacked: only
some input locations, at most so many inputs per page, a few instances of each route,
header inputs on fewer endpoints, or the first so many payloads of each technique.
Each is the operator's explicit choice, the engine counts what it left out
(``LocalDetectionEngine.coverage_report``), the scan's coverage warnings say so, and a
diff never calls a finding on a left-out input fixed (nor, under a payload limit, a
finding of a check that honours it: fewer payloads tried is not a fix).

The settings travel with the scan's policy and are applied for one run through a
context variable, like the scan's concurrency (detection/wire.py), so concurrent scans
in one worker each attack by their own.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, TypeVar

from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint

T = TypeVar("T")

#: Locations an attack setting may name, in the order the editor lists them.
LOCATIONS: tuple[str, ...] = tuple(loc.value for loc in InputLocation)


@dataclass(frozen=True)
class AttackSettings:
    #: Input locations to attack; None attacks every location.
    locations: frozenset[str] | None = None
    #: At most this many inputs of one page (method + canonical endpoint); None: all.
    max_inputs_per_page: int | None = None
    #: Instances of one route tested; None follows ``DAST_ROUTE_INPUT_SAMPLES``
    #: (default 0, every one); 0 tests every one.
    route_samples: int | None = None
    #: Endpoints that contribute header inputs; None follows
    #: ``DAST_MAX_HEADER_INPUT_ENDPOINTS`` (default 10); 0 tests no header inputs.
    header_endpoints: int | None = None
    #: Each injection check tries at most this many payloads of each technique on an
    #: input (``limited``), in its own order; None: every payload.
    payload_limit: int | None = None

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any] | None) -> AttackSettings | None:
        if not raw:
            return None
        locations = raw.get("locations")
        return cls(
            locations=frozenset(locations) if locations else None,
            max_inputs_per_page=raw.get("max_inputs_per_page"),
            route_samples=raw.get("route_samples"),
            header_endpoints=raw.get("header_endpoints"),
            payload_limit=raw.get("payload_limit"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "locations": sorted(self.locations) if self.locations is not None else None,
            "max_inputs_per_page": self.max_inputs_per_page,
            "route_samples": self.route_samples,
            "header_endpoints": self.header_endpoints,
            "payload_limit": self.payload_limit,
        }

    @property
    def narrows(self) -> bool:
        """Whether any setting can leave an input out beyond the deployment default."""
        return (
            (self.locations is not None and set(LOCATIONS) - self.locations != set())
            or self.max_inputs_per_page is not None
            or bool(self.route_samples)
            or self.header_endpoints is not None
            or self.payload_limit is not None
        )


#: The settings of the scan running in this context, or None (full coverage).
SCAN_ATTACK: ContextVar[AttackSettings | None] = ContextVar("scan_attack", default=None)


def current() -> AttackSettings | None:
    return SCAN_ATTACK.get()


def limited(payloads: Iterable[T]) -> tuple[T, ...]:
    """A check's payloads of one technique, cut to the scan policy's payload limit
    (its first N, in the check's own order); all of them when there is none."""
    items = tuple(payloads)
    attack = SCAN_ATTACK.get()
    if attack is None or not attack.payload_limit:
        return items
    return items[: attack.payload_limit]


#: (canonical endpoint, location, name): one input, as scans record it.
InputKey = tuple[str, str, str]


@dataclass(frozen=True)
class Unchanged:
    """What a changed-pages-only scan leaves out of its active pass: the inputs on
    ``pages``, whose inputs are the same as in the scan it compares with
    (api/state.py ``_unchanged_pages``) — except ``attack_anyway``, the inputs that
    scan never attacked (its active pass did not reach them, or its policy left them
    out). Those are attacked now like any input on a changed page: "unchanged" means
    "tested last time and the same since", never just "the same"."""

    pages: frozenset[str] = frozenset()
    attack_anyway: frozenset[InputKey] = frozenset()

    def skips(self, inp: InjectableInput) -> bool:
        endpoint = canonical_endpoint(inp.url)
        return (endpoint in self.pages
                and (endpoint, str(inp.location), inp.name) not in self.attack_anyway)


#: The changed-pages-only scan's :class:`Unchanged`; None for every other scan.
SCAN_UNCHANGED: ContextVar[Unchanged | None] = ContextVar("scan_unchanged", default=None)

