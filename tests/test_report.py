"""Coverage HTML and Navigator layer rendering. No engine needed."""

from __future__ import annotations

import json

from purpleloop.loop import RunResult, TechniqueResult
from purpleloop.models import Domain, Expect
from purpleloop.report import navigator_layer, render_html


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
