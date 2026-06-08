"""Loop orchestration against a fake Splunk backend (no Docker, no network)."""

from __future__ import annotations

from pathlib import Path

import pytest

from purpleloop.loop import RunResult, TechniqueResult, run_fixture, run_scenario
from purpleloop.models import Domain, Expect, load_scenario

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = ROOT / "scenarios"


class FakeClient:
    """Stands in for SplunkClient: returns the rows it was given for every search."""

    def __init__(self, rows: list[dict]) -> None:
        self._rows = rows
        self.posted: list[tuple[str, int]] = []

    def post_events(self, events: list[dict], index: str) -> int:
        self.posted.append((index, len(events)))
        return len(events)

    def search(self, spl: str, *args: object, **kwargs: object) -> list[dict]:
        return list(self._rows)

    def wait_for_count(self, index: str, expected: int, *args: object, **kwargs: object) -> None:
        return None

    def count(self, index: str, *args: object, **kwargs: object) -> int:
        return len(self._rows)

    def wait_for_window(self, index: str, *args: object, **kwargs: object) -> None:
        return None


def test_run_fixture_detection_fires():
    scenario = load_scenario(SCENARIOS, "linux-discovery")
    client = FakeClient(rows=[{"host": "victim01", "count": "2"}])
    run = run_fixture(scenario, client)  # type: ignore[arg-type]
    assert isinstance(run, RunResult)
    assert run.mode == "fixture"
    assert run.results[0].fired
    assert run.results[0].passed
    assert run.passed
    assert client.posted  # the fixture was ingested


def test_run_fixture_silent_detection_is_a_gap():
    scenario = load_scenario(SCENARIOS, "linux-discovery")
    run = run_fixture(scenario, FakeClient(rows=[]))  # type: ignore[arg-type]
    assert not run.results[0].fired
    assert not run.results[0].passed  # the example expects it to fire
    assert not run.passed


def test_technique_result_silent_expectation():
    quiet = TechniqueResult("T1000", Domain.HOST, "d", Expect.SILENT, hits=0)
    assert quiet.passed
    assert not quiet.fired
    noisy = TechniqueResult("T1000", Domain.HOST, "d", Expect.SILENT, hits=3)
    assert noisy.fired
    assert not noisy.passed


def test_unknown_mode_rejected():
    scenario = load_scenario(SCENARIOS, "linux-discovery")
    with pytest.raises(ValueError, match="unknown mode"):
        run_scenario(scenario, FakeClient(rows=[]), "bogus")  # type: ignore[arg-type]


def test_run_live_emulates_then_detects(monkeypatch):
    from purpleloop import loop as loop_mod
    from purpleloop.emulate import RunWindow

    monkeypatch.setattr(
        loop_mod, "emulate", lambda technique, container="pl-victim": RunWindow(1.0, 2.0)
    )
    scenario = load_scenario(SCENARIOS, "linux-discovery")
    run = loop_mod.run_live(scenario, FakeClient(rows=[{"x": "1"}]), settle=0.0)  # type: ignore[arg-type]
    assert run.mode == "live"
    assert run.results[0].fired
    assert run.passed
