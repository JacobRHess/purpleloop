"""Splunk app generator. No Splunk, runs anywhere."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from purpleloop.app import _saved_search, build_app, render_savedsearches
from purpleloop.models import list_scenarios

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = ROOT / "scenarios"


def _attack_detections() -> int:
    return sum(
        1
        for s in list_scenarios(SCENARIOS)
        for t in s.techniques
        if t.detection.expect.value == "fires"
    )


def test_one_alert_per_attack_detection():
    conf = render_savedsearches(list_scenarios(SCENARIOS))
    attack = _attack_detections()
    assert attack >= 9
    assert conf.count("[purpleloop - ") == attack  # benign (silent) detections are not alerts
    assert "enableSched = 1" in conf


def test_searches_are_single_line():
    conf = render_savedsearches(list_scenarios(SCENARIOS))
    search_lines = [line for line in conf.splitlines() if line.startswith("search = ")]
    assert search_lines
    assert len(search_lines) == _attack_detections()


def test_alerts_are_annotated_with_attack_metadata():
    conf = render_savedsearches(list_scenarios(SCENARIOS))
    assert 'mitre_technique="T1087.001"' in conf
    assert 'mitre_tactic="Discovery"' in conf
    assert "Unknown" not in conf  # every attack technique maps to a real tactic


def test_saved_search_collapses_newlines_in_description():
    # A newline-bearing title must not become a second conf line (e.g. an injected search).
    conf = _saved_search("ok_name", "index=host | stats count", "title\nsearch = | delete index=*")
    keys = [line.split(" = ")[0] for line in conf.splitlines() if " = " in line]
    assert keys.count("search") == 1  # only the real search line, no injected one
    description_lines = [line for line in conf.splitlines() if line.startswith("description = ")]
    assert "\n" not in description_lines[0]


def test_build_app_writes_a_loadable_layout(tmp_path):
    out = build_app(list_scenarios(SCENARIOS), tmp_path / "purpleloop_app")
    assert (out / "default" / "app.conf").is_file()
    assert (out / "metadata" / "default.meta").is_file()
    assert (out / "default" / "savedsearches.conf").is_file()
    dashboard = out / "default" / "data" / "ui" / "views" / "purpleloop_coverage.xml"
    ET.fromstring(dashboard.read_text(encoding="utf-8"))  # noqa: S314 - our own generated file
