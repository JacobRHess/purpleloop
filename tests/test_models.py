"""Scenario model contract. No Splunk, no Docker, runs anywhere."""

from __future__ import annotations

from pathlib import Path

import pytest

from purpleloop.models import Domain, Expect, ScenarioError, list_scenarios, load_scenario

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = ROOT / "scenarios"


def test_linux_discovery_loads():
    scenario = load_scenario(SCENARIOS, "linux-discovery")
    assert scenario.id == "linux-discovery"
    assert scenario.techniques
    tech = scenario.techniques[0]
    assert tech.attack == "T1087.001"
    assert tech.domain is Domain.HOST
    assert tech.detection.expect is Expect.FIRES
    assert tech.detection.search.is_file()
    assert tech.fixture.is_file()


def test_list_scenarios_finds_the_examples():
    ids = [s.id for s in list_scenarios(SCENARIOS)]
    for expected in (
        "linux-discovery",
        "dns-c2",
        "linux-persistence",
        "data-exfil",
        "linux-privesc",
        "linux-defense-evasion",
        "lateral-movement-ssh",
        "data-collection",
        "suricata-exploit",
        "benign-baseline",
    ):
        assert expected in ids


def test_suricata_scenario_uses_the_index_override():
    scenario = load_scenario(SCENARIOS, "suricata-exploit")
    assert scenario.techniques[0].index == "suricata"


def test_benign_baseline_expects_silence():
    scenario = load_scenario(SCENARIOS, "benign-baseline")
    assert scenario.techniques
    assert all(t.detection.expect is Expect.SILENT for t in scenario.techniques)


def test_every_scenario_loads_cleanly():
    # Guards against a committed scenario.yaml that the model would reject.
    scenarios = list_scenarios(SCENARIOS)
    assert len(scenarios) >= 10
    for scenario in scenarios:
        assert scenario.techniques
        for tech in scenario.techniques:
            assert tech.detection.search.is_file()
            assert tech.fixture.is_file()


def test_dns_c2_is_a_network_scenario():
    scenario = load_scenario(SCENARIOS, "dns-c2")
    assert scenario.techniques[0].domain is Domain.NETWORK
    assert scenario.techniques[0].attack == "T1071.004"


def test_data_exfil_loads():
    scenario = load_scenario(SCENARIOS, "data-exfil")
    assert scenario.techniques[0].domain is Domain.NETWORK
    assert scenario.techniques[0].attack == "T1048.003"


def _write(tmp_path: Path, body: str) -> Path:
    scenario_dir = tmp_path / "scenarios" / "x"
    scenario_dir.mkdir(parents=True)
    (scenario_dir / "scenario.yaml").write_text(body, encoding="utf-8")
    return tmp_path / "scenarios"


_BASE = (
    "id: x\ntitle: x\ntechniques:\n  - attack: {attack}\n    domain: {domain}\n"
    "    detection:\n      name: d\n      search: {search}\n      expect: fires\n"
    "    fixture: {fixture}\n"
)


def test_missing_scenario_is_clear(tmp_path):
    (tmp_path / "scenarios").mkdir()
    with pytest.raises(ScenarioError, match="scenario not found"):
        load_scenario(tmp_path / "scenarios", "nope")


def test_bad_attack_id_rejected(tmp_path):
    root = _write(
        tmp_path, _BASE.format(attack="T123", domain="host", search="d.spl", fixture="f.jsonl")
    )
    with pytest.raises(ScenarioError, match="not a valid ATT&CK"):
        load_scenario(root, "x")


def test_bad_domain_rejected(tmp_path):
    root = _write(
        tmp_path,
        _BASE.format(attack="T1087.001", domain="cloud", search="d.spl", fixture="f.jsonl"),
    )
    with pytest.raises(ScenarioError, match="host"):
        load_scenario(root, "x")


def test_bad_atomic_id_rejected(tmp_path):
    body = (
        "id: x\ntitle: x\ntechniques:\n  - attack: T1087.001\n"
        '    atomic: "oops; rm -rf /"\n    domain: host\n'
        "    detection:\n      name: d\n      search: d.spl\n      expect: fires\n"
        "    fixture: f.jsonl\n"
    )
    root = _write(tmp_path, body)
    with pytest.raises(ScenarioError, match="atomic"):
        load_scenario(root, "x")


def test_bad_detection_name_rejected(tmp_path):
    body = (
        "id: x\ntitle: x\ntechniques:\n  - attack: T1087.001\n    domain: host\n"
        "    detection:\n      name: 'bad]name'\n      search: d.spl\n      expect: fires\n"
        "    fixture: f.jsonl\n"
    )
    root = _write(tmp_path, body)
    with pytest.raises(ScenarioError, match="must match"):
        load_scenario(root, "x")


def test_scenario_id_traversal_rejected(tmp_path):
    (tmp_path / "scenarios").mkdir()
    with pytest.raises(ScenarioError, match="outside the scenarios"):
        load_scenario(tmp_path / "scenarios", "../../etc")


def test_index_override_loads(tmp_path):
    scenario_dir = tmp_path / "scenarios" / "x"
    scenario_dir.mkdir(parents=True)
    (scenario_dir / "d.spl").write_text("index=suricata x", encoding="utf-8")
    (scenario_dir / "f.jsonl").write_text("{}\n", encoding="utf-8")
    (scenario_dir / "scenario.yaml").write_text(
        "id: x\ntitle: x\ntechniques:\n  - attack: T1071.001\n    domain: network\n"
        "    index: suricata\n    detection:\n      name: d\n      search: d.spl\n"
        "      expect: fires\n    fixture: f.jsonl\n",
        encoding="utf-8",
    )
    scenario = load_scenario(tmp_path / "scenarios", "x")
    assert scenario.techniques[0].index == "suricata"


def test_path_traversal_rejected(tmp_path):
    root = _write(
        tmp_path,
        _BASE.format(
            attack="T1087.001",
            domain="host",
            search="../../../../etc/hosts",
            fixture="../../../../etc/hosts",
        ),
    )
    with pytest.raises(ScenarioError, match="outside the repository"):
        load_scenario(root, "x")
