"""CLI dispatch and error-to-exit-code mapping. No Splunk: the run path here errors
before any client is built (bad scenario), so nothing touches the network."""

from __future__ import annotations

from pathlib import Path

import pytest

from purpleloop import cli

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _pin_scenarios(monkeypatch):
    monkeypatch.setattr(cli, "_scenarios_root", lambda: ROOT / "scenarios")


def test_list_prints_scenarios(capsys):
    assert cli.main(["list"]) == 0
    out = capsys.readouterr().out
    assert "linux-discovery" in out
    assert "dns-c2" in out


def test_run_unknown_scenario_exits_2(capsys):
    assert cli.main(["run", "--scenario", "nope"]) == 2
    assert "scenario error" in capsys.readouterr().err


def test_unknown_command_exits_nonzero():
    with pytest.raises(SystemExit) as exc:
        cli.main(["does-not-exist"])
    assert exc.value.code != 0


def test_build_app_command(tmp_path):
    out = tmp_path / "app"
    assert cli.main(["build-app", "--out", str(out)]) == 0
    assert (out / "default" / "savedsearches.conf").is_file()


def test_forward_command(monkeypatch):
    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def wait_ready(self, *args, **kwargs):
            return None

    seen = {}
    monkeypatch.setattr(cli, "SplunkClient", FakeClient)
    monkeypatch.setattr(cli, "SplunkConfig", lambda **kwargs: None)
    monkeypatch.setattr(cli, "forward", lambda client, container: seen.setdefault("c", container))
    assert cli.main(["forward", "--container", "pl-victim"]) == 0
    assert seen["c"] == "pl-victim"


def test_run_writes_report_and_layer(tmp_path, monkeypatch):
    from purpleloop.loop import RunResult, TechniqueResult
    from purpleloop.models import Domain, Expect

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def wait_ready(self, *args, **kwargs):
            return None

    run = RunResult(
        "linux-discovery",
        "fixture",
        (TechniqueResult("T1087.001", Domain.HOST, "d", Expect.FIRES, hits=1),),
    )
    monkeypatch.setattr(cli, "SplunkClient", FakeClient)
    monkeypatch.setattr(cli, "SplunkConfig", lambda **kwargs: None)
    monkeypatch.setattr(cli, "run_scenario", lambda *args, **kwargs: run)

    report = tmp_path / "c.html"
    layer = tmp_path / "c.json"
    code = cli.main(
        ["run", "--scenario", "linux-discovery", "--report", str(report), "--layer", str(layer)]
    )
    assert code == 0
    assert report.exists()
    assert layer.exists()


def test_coverage_writes_combined_view(tmp_path, monkeypatch):
    from purpleloop.loop import RunResult, TechniqueResult
    from purpleloop.models import Domain, Expect

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def wait_ready(self, *args, **kwargs):
            return None

    monkeypatch.setattr(cli, "SplunkClient", FakeClient)
    monkeypatch.setattr(cli, "SplunkConfig", lambda **kwargs: None)
    monkeypatch.setattr(
        cli,
        "run_scenario",
        lambda scenario, client, mode, slot=0: RunResult(
            scenario.id,
            mode,
            (TechniqueResult("T1000", Domain.HOST, "d", Expect.FIRES, hits=1),),
        ),
    )

    report = tmp_path / "overview.html"
    layer = tmp_path / "overview.json"
    code = cli.main(["coverage", "--report", str(report), "--layer", str(layer)])
    assert code == 0
    assert report.exists()
    assert layer.exists()
