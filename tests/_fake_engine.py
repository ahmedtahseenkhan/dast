"""A detection engine that returns fixed findings and sends nothing.

A subclass of the real engine, so a scan run through it reads the same interface the
runner uses on a real one: the pass report, the partial findings, the stop reason.
"""

from __future__ import annotations

from detection import Finding
from detection.orchestrator import LocalDetectionEngine


class FixedFindingsEngine(LocalDetectionEngine):
    def __init__(self, findings: list[Finding]) -> None:
        super().__init__(active_checks=[], passive_checks=[])
        self.findings = list(findings)

    async def run(self, prober, inputs, endpoints, on_progress=None, *, deadline=None):  # type: ignore[no-untyped-def]
        self._collected = list(self.findings)
        return list(self.findings)
