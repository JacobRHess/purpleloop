"""Coverage HTML and Navigator layer rendering. No engine needed."""

from __future__ import annotations

import json

from purpleloop.loop import RunResult, TechniqueResult
from purpleloop.models import Domain, Expect
from purpleloop.report import (
    navigator_layer,
    navigator_layer_combined,
    render_html,
    render_overview,
)


def _run() -> RunResult:
    return RunResult(
        scenario_id="demo",
        mode="fixture",
        results=(
            TechniqueResult("T1087.001", Domain.HOST, "local_account_enum", Expect.FIRES, hits=2),
            TechniqueResult("T1071.001", Domain.NETWORK, "beacon", Expect.FIRES, hits=0),
        ),
    )


def test_render_html_is_deterministic_and_complete():
    run = _run()
    first = render_html(run)
    assert first == render_html(run)
    assert first.startswith("<!doctype html>")
    assert "T1087.001" in first
    assert "local_account_enum" in first
    assert "pill pass" in first  # the fired-as-expected technique
    assert "pill fail" in first  # the gap
    assert "http://" not in first
    assert "<script" not in first


def test_navigator_layer_scores_coverage():
    layer = json.loads(navigator_layer(_run()))
    assert layer["domain"] == "enterprise-attack"
    scores = {t["techniqueID"]: t["score"] for t in layer["techniques"]}
    assert scores["T1087.001"] == 100  # passed
    assert scores["T1071.001"] == 0  # gap


def _two_runs() -> list[RunResult]:
    return [
        RunResult(
            "a",
            "fixture",
            (TechniqueResult("T1087.001", Domain.HOST, "d", Expect.FIRES, hits=1),),
        ),
        RunResult(
            "b",
            "fixture",
            (
                TechniqueResult("T1087.001", Domain.HOST, "d2", Expect.FIRES, hits=0),
                TechniqueResult("T1071.004", Domain.NETWORK, "dns", Expect.FIRES, hits=2),
            ),
        ),
    ]


def test_render_overview_lists_every_scenario():
    out = render_overview(_two_runs())
    assert out.startswith("<!doctype html>")
    assert "lab coverage" in out
    assert "T1071.004" in out
    assert "<script" not in out


def test_overview_has_killchain_coverage():
    out = render_overview(_two_runs())
    assert "kill-chain coverage" in out
    assert "Discovery" in out  # T1087.001 fired -> its tactic shown as covered
    assert "Command and Control" in out  # T1071.004 fired


def test_navigator_layer_combined_dedupes_and_scores():
    layer = json.loads(navigator_layer_combined(_two_runs()))
    ids = [t["techniqueID"] for t in layer["techniques"]]
    assert ids.count("T1087.001") == 1  # deduped across the two runs
    scores = {t["techniqueID"]: t["score"] for t in layer["techniques"]}
    assert scores["T1087.001"] == 100  # passed in run a, so covered overall
    assert scores["T1071.004"] == 100
