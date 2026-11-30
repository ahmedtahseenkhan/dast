"""Route sampling: an opt-in cut of one route's inputs to N instances (2026-11-30).

A news site's author pages, ``/authors/<id>/<name>``, gave the active pass 21 inputs
on one handler, and each was sent the whole payload set. With
``DAST_ROUTE_INPUT_SAMPLES=2`` two instances of a route are tested, as the crawler
fetches two pages of a template; the rest are counted and the report says so.

It is OFF by default. The recall suite's targets (DVWA, Juice Shop) have no route of
that shape, so a pass there proved nothing about it, and the owner chose to keep every
input until a measured target shows the cut is safe.
"""

from __future__ import annotations

import asyncio
import re
from datetime import UTC, datetime
from html import unescape

from detection.orchestrator import LocalDetectionEngine, _budget
from reports import ScanReport, render_html
from scanner.inputs import InjectableInput, InputLocation, path_inputs, route_shape


def _path(url: str) -> list[InjectableInput]:
    return path_inputs(url)


def test_a_slug_after_an_id_is_part_of_the_route_in_any_script() -> None:
    latin = route_shape("https://news.example/authors/{id}/ahmed-hussain")
    urdu = route_shape("https://news.example/authors/{id}/%D9%85%D8%AD%D9%85%D8%AF-%D8%B8%D8%B1%DB%8C%D9%81")
    assert latin == urdu == "news.example/authors/{id}/{slug}"
    assert route_shape("https://news.example/authors/11/ahmed-hussain/{id2}") == \
        route_shape("https://news.example/authors/48/hasnat-mughal/{id2}")


def test_an_action_after_an_id_is_not_a_slug() -> None:
    # /users/{id}/edit and /users/{id}/delete are different handlers.
    assert route_shape("https://app/users/{id}/edit") != route_shape("https://app/users/{id}/delete")
    # And a slug not after an identifier is a route word: /blog/my-post is its own page.
    assert route_shape("https://app/blog/my-post") != route_shape("https://app/blog/other-post")


def test_two_inputs_per_route_are_kept_and_the_rest_counted(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_ROUTE_INPUT_SAMPLES", "2")
    authors = [f"https://news.example/authors/{n}/author-{n}-name" for n in (11, 48, 112, 269, 270)]
    inputs = [i for url in authors for i in _path(url)]
    other = _path("https://news.example/news/123/some-story")
    query = InjectableInput(url="https://news.example/search", method="GET",
                            location=InputLocation.QUERY, name="q", example_value="x")
    kept, over_header, repeats = _budget([*inputs, *other, query])
    assert over_header == 0
    assert repeats == 3
    assert len([k for k in kept if "/authors/" in k.url]) == 2
    assert [k for k in kept if "/news/" in k.url] == other and query in kept


def test_samples_are_the_same_on_every_run_whatever_the_order(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_ROUTE_INPUT_SAMPLES", "2")
    urls = [f"https://news.example/authors/{n}/author-{n}" for n in (270, 11, 48)]
    forward = _budget([i for u in urls for i in _path(u)])[0]
    backward = _budget([i for u in reversed(urls) for i in _path(u)])[0]
    assert sorted(i.url for i in forward) == sorted(i.url for i in backward)


def test_the_default_tests_every_instance(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # Off unless asked for: six author pages, six inputs tested, nothing counted as
    # skipped — the coverage every scan had before the sampler existed.
    monkeypatch.delenv("DAST_ROUTE_INPUT_SAMPLES", raising=False)
    inputs = [i for n in range(6) for i in _path(f"https://news.example/authors/{n + 1}/a-{n}")]
    kept, _, repeats = _budget(inputs)
    assert kept == inputs and repeats == 0


def test_zero_also_tests_every_instance(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_ROUTE_INPUT_SAMPLES", "0")
    inputs = [i for n in range(6) for i in _path(f"https://news.example/authors/{n + 1}/a-{n}")]
    kept, _, repeats = _budget(inputs)
    assert kept == inputs and repeats == 0


def test_work_units_and_coverage_report_count_the_same(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_ROUTE_INPUT_SAMPLES", "2")
    from tests.test_detection_integration import _RecordingProber  # noqa: PLC0415

    class _PathCheck:
        check_id = "path-only"
        name = "path only"

        def applies_to(self, inp: InjectableInput) -> bool:
            return inp.location == InputLocation.PATH

        async def run(self, inp, prober):  # type: ignore[no-untyped-def]
            return []

    engine = LocalDetectionEngine(active_checks=[_PathCheck()], passive_checks=[])
    inputs = [i for n in range(5) for i in _path(f"https://news.example/authors/{n + 1}/a-{n}")]
    assert engine.work_units(inputs, []) == 2
    asyncio.run(engine.run(_RecordingProber(), inputs, []))
    report = engine.coverage_report()
    assert report["inputs_total"] == 2 and report["inputs_route_repeats"] == 3


def test_the_report_says_which_inputs_were_left_out_and_why() -> None:
    t0 = datetime(2026, 11, 30, tzinfo=UTC)
    report = ScanReport(
        scan_id="s1", target="news.example", seed_url="https://news.example/",
        status="completed", started_at=t0, finished_at=t0, generated_at=t0, findings=[],
        stats={"active": True, "injectable_inputs": 241, "inputs_tested": 73,
               "inputs_total": 73, "inputs_capped": 156, "inputs_route_repeats": 12})
    html = re.sub(r"<script.*?</script>|<style.*?</style>", "", render_html(report), flags=re.S)
    text = re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", html)))
    assert ("Inputs tested 73 of 73 (12 more on routes already tested; "
            "156 more over the per-scan limit)") in text
