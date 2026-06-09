"""Typed scenario model loaded from YAML.

A scenario names ATT&CK techniques; each technique carries the Atomic Red Team test
that emulates it (live mode), the telemetry domain it lives in, the detection that
should catch it, and a committed telemetry fixture (fixture mode). The loader treats
the YAML as untrusted input even though it is checked in: ATT&CK ids are format
checked, every referenced path is resolved and required to stay inside the repo, and
the small enums are closed. Same posture as the flipperdetect manifest loader.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import yaml

_ATTACK_ID_RE = re.compile(r"^(T\d{4}(\.\d{3})?|TA\d{4}|S\d{4}|G\d{4}|M\d{4})$")
# An atomic id is a technique plus a test number. It is interpolated into the
# Invoke-AtomicTest command in live mode, so it must be strictly constrained here
# to keep a malicious scenario.yaml from reaching pwsh as arbitrary script.
_ATOMIC_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?-\d+$")
_INDEX_RE = re.compile(r"^[a-z0-9_]+$")
# A detection name becomes a Splunk savedsearches.conf stanza header and an alert name when
# the app is generated, so it is constrained to a flat token. This keeps a newline or a
# bracket in a malicious scenario.yaml from injecting a second stanza or config key.
_DETECTION_NAME_RE = re.compile(r"^[A-Za-z0-9 _.-]{1,80}$")
_SCENARIO_MAX_BYTES = 1 * 1024 * 1024


class Domain(StrEnum):
    HOST = "host"
    NETWORK = "network"


class Expect(StrEnum):
    FIRES = "fires"
    SILENT = "silent"


class ScenarioError(ValueError):
    """Raised when a scenario.yaml is malformed or points outside the repo."""


@dataclass(frozen=True, slots=True)
class Detection:
    name: str
    search: Path
    expect: Expect


@dataclass(frozen=True, slots=True)
class Technique:
    attack: str
    atomic: str | None
    domain: Domain
    detection: Detection
    fixture: Path
    index: str | None = None


@dataclass(frozen=True, slots=True)
class Scenario:
    id: str
    title: str
    root: Path
    techniques: tuple[Technique, ...]


def _require(mapping: dict[str, object], key: str, ctx: str) -> object:
    if key not in mapping:
        raise ScenarioError(f"{ctx}: missing required key {key!r}")
    return mapping[key]


def _require_str(mapping: dict[str, object], key: str, ctx: str) -> str:
    value = _require(mapping, key, ctx)
    if not isinstance(value, str):
        raise ScenarioError(f"{ctx}: {key!r} must be a string, got {type(value).__name__}")
    return value


def _contained_path(repo_root: Path, base: Path, raw: object, field: str) -> Path:
    if not isinstance(raw, str) or not raw.strip():
        raise ScenarioError(f"{field}: expected a non-empty path string, got {raw!r}")
    candidate = (base / raw).resolve()
    if not candidate.is_relative_to(repo_root):
        raise ScenarioError(f"{field}: {raw!r} resolves outside the repository")
    if not candidate.is_file():
        raise ScenarioError(f"{field}: {candidate} does not exist")
    return candidate


def _parse_detection(repo_root: Path, base: Path, raw: object, ctx: str) -> Detection:
    if not isinstance(raw, dict):
        raise ScenarioError(f"{ctx}.detection: must be a mapping")
    try:
        expect = Expect(_require_str(raw, "expect", f"{ctx}.detection"))
    except ValueError as exc:
        raise ScenarioError(f"{ctx}.detection.expect: must be 'fires' or 'silent'") from exc
    name = _require_str(raw, "name", f"{ctx}.detection")
    if not _DETECTION_NAME_RE.match(name):
        raise ScenarioError(f"{ctx}.detection.name: must match [A-Za-z0-9 _.-] (1-80 chars)")
    return Detection(
        name=name,
        search=_contained_path(
            repo_root, base, _require(raw, "search", f"{ctx}.detection"), f"{ctx}.detection.search"
        ),
        expect=expect,
    )


def _parse_technique(repo_root: Path, base: Path, raw: object, index: int) -> Technique:
    ctx = f"techniques[{index}]"
    if not isinstance(raw, dict):
        raise ScenarioError(f"{ctx}: each technique must be a mapping")

    attack = _require_str(raw, "attack", ctx)
    if not _ATTACK_ID_RE.match(attack):
        raise ScenarioError(f"{ctx}: {attack!r} is not a valid ATT&CK identifier")

    try:
        domain = Domain(_require_str(raw, "domain", ctx))
    except ValueError as exc:
        raise ScenarioError(f"{ctx}.domain: must be 'host' or 'network'") from exc

    atomic = raw.get("atomic")
    if atomic is not None and (not isinstance(atomic, str) or not _ATOMIC_ID_RE.match(atomic)):
        raise ScenarioError(f"{ctx}.atomic: must look like 'T1234.001-2'")

    lab_index = raw.get("index")
    if lab_index is not None and (not isinstance(lab_index, str) or not _INDEX_RE.match(lab_index)):
        raise ScenarioError(f"{ctx}.index: must be a simple index name ([a-z0-9_]+)")

    return Technique(
        attack=attack,
        atomic=atomic,
        domain=domain,
        index=lab_index,
        detection=_parse_detection(repo_root, base, _require(raw, "detection", ctx), ctx),
        fixture=_contained_path(repo_root, base, _require(raw, "fixture", ctx), f"{ctx}.fixture"),
    )


def load_scenario(scenarios_root: Path, scenario_id: str) -> Scenario:
    repo_root = scenarios_root.resolve().parent
    base = (scenarios_root / scenario_id).resolve()
    if not base.is_relative_to(scenarios_root.resolve()):
        raise ScenarioError(f"scenario id {scenario_id!r} resolves outside the scenarios directory")
    manifest = base / "scenario.yaml"

    try:
        size = manifest.stat().st_size
    except FileNotFoundError as exc:
        raise ScenarioError(f"scenario not found: {manifest}") from exc
    if size > _SCENARIO_MAX_BYTES:
        raise ScenarioError(f"{manifest.name} is {size} bytes, exceeds cap")

    try:
        doc = yaml.safe_load(manifest.read_text(encoding="utf-8", errors="replace"))
    except yaml.YAMLError as exc:
        raise ScenarioError(f"scenario is not valid YAML: {exc}") from exc
    if not isinstance(doc, dict) or "techniques" not in doc:
        raise ScenarioError("scenario must be a mapping with a 'techniques' list")

    raw_techniques = doc["techniques"]
    if not isinstance(raw_techniques, list) or not raw_techniques:
        raise ScenarioError("'techniques' must be a non-empty list")
    if _require_str(doc, "id", "scenario") != scenario_id:
        raise ScenarioError(f"scenario id {doc['id']!r} does not match directory {scenario_id!r}")

    techniques = tuple(
        _parse_technique(repo_root, base, raw, i) for i, raw in enumerate(raw_techniques)
    )
    return Scenario(
        id=scenario_id,
        title=_require_str(doc, "title", "scenario"),
        root=base,
        techniques=techniques,
    )


def list_scenarios(scenarios_root: Path) -> list[Scenario]:
    return [
        load_scenario(scenarios_root, p.name)
        for p in sorted(scenarios_root.iterdir())
        if (p / "scenario.yaml").is_file()
    ]
