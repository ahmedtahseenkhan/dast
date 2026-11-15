"""Guardrail: a finding's Risk Level and its CVSS band must not contradict.

Risk Level is what ``--fail-on`` gates on; CVSS is scored per finding to sit in the
same band (detection/scoring.py), apart from the few ids rated apart on purpose with
a stated reason. Any other gap and the report contradicts itself in front of the
client.

This regressed once already: checks whose severity varies per finding (a Low
``.htaccess`` and a High ``.env`` from the same check) shared a single class-level
CVSS preset, so a Low finding shipped with a 7.5/High vector.
"""

from __future__ import annotations

import importlib
import inspect
import pkgutil

import pytest

import detection.checks as checks_pkg
from detection.checks.info_disclosure import SensitiveDataExposureCheck
from detection.checks.sensitive_files import _PATHS
from detection.cvss import CvssMetrics
from detection.engine import Severity
from detection.scoring import agrees

_BAND = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "none": 0}


def _band(value: str) -> int:
    return _BAND[str(value).lower()]


def _gap(severity: Severity, metrics: CvssMetrics) -> int:
    return abs(_band(metrics.rating) - _band(severity))


def _check_classes() -> list[type]:
    found: list[type] = []
    for mod_info in pkgutil.iter_modules(checks_pkg.__path__):
        if mod_info.name.startswith("_"):
            continue
        module = importlib.import_module(f"detection.checks.{mod_info.name}")
        for obj in vars(module).values():
            if not inspect.isclass(obj) or obj.__module__ != module.__name__:
                continue
            if getattr(obj, "check_id", None) and getattr(obj, "severity", None):
                found.append(obj)
    return found


@pytest.mark.parametrize("check_cls", _check_classes(), ids=lambda c: c.check_id)
def test_class_severity_matches_cvss_band(check_cls: type) -> None:
    """The same band, not "at most one apart": a one-band gap was what made reports
    say "CVSS rates this class Medium in the abstract" on most findings. The ids
    rated apart on purpose are listed, with their reason, in detection/scoring.py."""
    metrics = getattr(check_cls, "cvss", None)
    if not isinstance(metrics, CvssMetrics):
        pytest.skip(f"{check_cls.check_id} declares no CVSS metrics")
    assert agrees(check_cls.check_id, str(check_cls.severity), metrics), (
        f"{check_cls.check_id}: Risk Level {check_cls.severity} vs CVSS "
        f"{metrics.score} ({metrics.rating}) is {_gap(check_cls.severity, metrics)} bands "
        f"apart. Give the check metrics that match what it proves, or correct its severity."
    )


@pytest.mark.parametrize("entry", _PATHS, ids=lambda e: e.path)
def test_sensitive_file_entry_scores_match_its_severity(entry) -> None:
    """Per-file severity needs per-file metrics, not one preset for the whole list."""
    assert _gap(entry.severity, entry.cvss) == 0, (
        f"{entry.path}: severity {entry.severity} vs CVSS {entry.cvss.score} "
        f"({entry.cvss.rating})."
    )


def test_firebase_web_key_is_not_reported_as_a_leaked_secret() -> None:
    """A Firebase web config key is a public identifier; scoring it as key material
    hands the client a fair reason to dismiss the finding."""
    check = SensitiveDataExposureCheck()
    body = (
        '<script>const firebaseConfig={apiKey:"AIzaSyCuQRh3JREOHoqFHo7S3JHnHfspt4cbTg4",'
        'authDomain:"example.firebaseapp.com",messagingSenderId:"695113886738"};</script>'
    )
    findings = _inspect(check, body)
    keys = [f for f in findings if "API key" in f.title]
    assert len(keys) == 1
    finding = keys[0]
    assert finding.severity is Severity.LOW
    assert finding.cvss is not None and _gap(finding.severity, finding.cvss) == 0
    assert "rotating it alone achieves nothing" in finding.remediation.lower()


def test_bare_google_api_key_outside_firebase_stays_high() -> None:
    check = SensitiveDataExposureCheck()
    body = 'let k = "AIzaSyCuQRh3JREOHoqFHo7S3JHnHfspt4cbTg4"; fetch(endpoint + k);'
    keys = [f for f in _inspect(check, body) if "API key" in f.title]
    assert len(keys) == 1
    assert keys[0].severity is Severity.HIGH


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(
            '<script>window.adsense="ca-pub-4054659650938153";</script>',
            id="adsense-publisher-id",
        ),
        pytest.param(
            "googletag.defineSlot('/123/x',[300,250],'div-gpt-ad-1761920329905-0')",
            id="gpt-ad-slot-id",
        ),
        pytest.param('{"ts":1761920329905}', id="epoch-millisecond-timestamp"),
        pytest.param('<img src="/i/1234567890123456.jpg">', id="numeric-asset-name"),
    ],
)
def test_adtech_identifiers_are_not_reported_as_card_numbers(body: str) -> None:
    """Digit-shaped ids a client correctly disputed as false positives.

    Luhn alone never sufficed — about one run in ten passes it by chance — so a match
    now also needs a real issuer prefix at a brand-appropriate length.
    """
    check = SensitiveDataExposureCheck()
    assert not [f for f in _inspect(check, body) if "card" in f.title.lower()]


@pytest.mark.parametrize(
    "pan",
    ["4242424242424242", "4242 4242 4242 4242", "5555555555554444", "378282246310005"],
)
def test_real_pans_are_still_reported(pan: str) -> None:
    """The tightening must not cost us the finding it exists for."""
    check = SensitiveDataExposureCheck()
    cards = [f for f in _inspect(check, f'{{"card":"{pan}"}}') if "card" in f.title.lower()]
    assert len(cards) == 1
    assert cards[0].cvss is not None, "a PII finding must carry metrics, not 'Not scored'"


def _inspect(check, body: str):
    from scanner.transport import HttpTransaction

    return check.inspect(
        HttpTransaction(
            method="GET",
            url="https://example.test/",
            status_code=200,
            response_headers={"content-type": "text/html"},
            text=body,
            elapsed_ms=1.0,
            request_headers={},
        )
    )
