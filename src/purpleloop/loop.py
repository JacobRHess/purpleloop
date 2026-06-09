"""Run a scenario through the loop and record what fired.

Fixture mode is the backbone and what CI exercises: replay each technique's
committed telemetry into Splunk, wait for it to be searchable, run the detection,
and record whether it fired. Live mode (emulate the technique on the victim and
capture real telemetry) shares the detect/report half and is wired in Phase 3.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from purpleloop.emulate import emulate
from purpleloop.models import Domain, Expect, Scenario, Technique
from purpleloop.sigma import detection_spl
from purpleloop.splunk import SplunkClient

# The lab index a domain's telemetry lands in by default, and therefore where its
# detection looks. A technique can override this (a Suricata network detection sets
# index: suricata in its scenario) via Technique.index.
_DOMAIN_INDEX: dict[Domain, str] = {Domain.HOST: "host", Domain.NETWORK: "zeek"}

# Fixture runs are stamped into a per-scenario time window so a detection only ever sees
# its own run's events, never another scenario that shares the same index. Without this a
# benign (expect: silent) scenario would match a malicious scenario's events sitting in
# the same index. Each scenario gets its own day-wide slot, far wider than any fixture.
_SLOT_BASE = 1_600_000_000.0
_SLOT_GAP = 86_400.0


def _index_for(technique: Technique) -> str:
    return technique.index or _DOMAIN_INDEX[technique.domain]


@dataclass(frozen=True, slots=True)
class TechniqueResult:
    attack: str
    domain: Domain
    detection: str
    expect: Expect
    hits: int

    @property
    def fired(self) -> bool:
        return self.hits > 0

    @property
    def passed(self) -> bool:
        return self.fired if self.expect is Expect.FIRES else not self.fired


@dataclass(frozen=True, slots=True)
class RunResult:
    scenario_id: str
    mode: str
    results: tuple[TechniqueResult, ...]

    @property
    def passed(self) -> bool:
        return all(r.passed for r in self.results)


def _load_fixture(technique: Technique) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for line in technique.fixture.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped:
            events.append(json.loads(stripped))
    return events


def _evaluate(
    technique: Technique, client: SplunkClient, earliest: str = "-10y", latest: str = "now"
) -> TechniqueResult:
    rows = client.search(detection_spl(technique.detection.search), earliest, latest)
    return TechniqueResult(
        attack=technique.attack,
        domain=technique.domain,
        detection=technique.detection.name,
        expect=technique.detection.expect,
        hits=len(rows),
    )


def run_fixture(scenario: Scenario, client: SplunkClient, slot: int = 0) -> RunResult:
    window_start = _SLOT_BASE + slot * _SLOT_GAP
    earliest = str(window_start - 1.0)
    latest = str(window_start + _SLOT_GAP - 1.0)

    ingested: dict[str, int] = {}
    baseline: dict[str, int] = {}
    stamp = window_start
    for technique in scenario.techniques:
        index = _index_for(technique)
        # Record the index's current size before adding to it, so the wait below waits
        # for THIS run's events to be searchable rather than being satisfied by events a
        # previous scenario left in the same index.
        if index not in baseline:
            baseline[index] = client.count(index)
        events = _load_fixture(technique)
        for event in events:
            event["_time"] = stamp  # place this run's events in its own time window
            stamp += 1.0
        client.post_events(events, index=index)
        ingested[index] = ingested.get(index, 0) + len(events)

    for index, added in ingested.items():
        client.wait_for_count(index, baseline[index] + added)

    results = tuple(
        _evaluate(technique, client, earliest=earliest, latest=latest)
        for technique in scenario.techniques
    )
    return RunResult(scenario_id=scenario.id, mode="fixture", results=results)


def run_live(
    scenario: Scenario, client: SplunkClient, container: str = "pl-victim", settle: float = 30.0
) -> RunResult:
    """Emulate each technique on the victim and detect against the telemetry it
    produced. The sensors stream into Splunk during the run; after emulation the loop
    waits (up to `settle`) for the window's telemetry to be searchable, then runs the
    detection scoped to that window. Requires the lab up and the victim provisioned
    (Phase 3 infra)."""
    results: list[TechniqueResult] = []
    for technique in scenario.techniques:
        index = _index_for(technique)
        window = emulate(technique, container=container)
        earliest = str(window.start - 1.0)
        latest = str(window.end + 60.0)
        client.wait_for_window(index, earliest, latest, timeout=settle)
        results.append(_evaluate(technique, client, earliest=earliest, latest=latest))
    return RunResult(scenario_id=scenario.id, mode="live", results=tuple(results))


def run_scenario(scenario: Scenario, client: SplunkClient, mode: str, slot: int = 0) -> RunResult:
    if mode == "fixture":
        return run_fixture(scenario, client, slot=slot)
    if mode == "live":
        return run_live(scenario, client)
    raise ValueError(f"unknown mode {mode!r}")
