"""Intelligence layer — detection engine, checks, verification, scoring.

Contains NO code that touches target traffic. In Phase 1 only the interface
(``detection.engine``) exists; checks and verification arrive in Phase 3.
See PLAN.md §4, §8.
"""

from __future__ import annotations

from scanner.inputs import InjectableInput, InputLocation

from .engine import (
    Candidate,
    DetectionEngine,
    Finding,
    Probe,
    RiskClass,
    Severity,
)
from .orchestrator import LocalDetectionEngine, build_default_engine
from .stride import Stride, stride_for_cwe

__all__ = [
    "Candidate",
    "DetectionEngine",
    "Finding",
    "InjectableInput",
    "InputLocation",
    "LocalDetectionEngine",
    "Probe",
    "RiskClass",
    "Severity",
    "Stride",
    "build_default_engine",
    "stride_for_cwe",
]
