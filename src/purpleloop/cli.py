"""`purpleloop` command.

purpleloop list                  scenarios and their ATT&CK techniques
purpleloop run --scenario ID     run the loop (--mode fixture|live), optionally
                                 writing --report (HTML) and --layer (Navigator)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from purpleloop.app import build_app, render_savedsearches
from purpleloop.emulate import EmulationError
from purpleloop.forward import forward
from purpleloop.loop import RunResult, run_scenario
from purpleloop.models import ScenarioError, list_scenarios, load_scenario
from purpleloop.report import (
    navigator_layer,
    navigator_layer_combined,
    render_html,
    render_overview,
)
from purpleloop.splunk import SplunkClient, SplunkConfig, SplunkError


def _scenarios_root() -> Path:
    # The package lives at <root>/src/purpleloop; scenarios sit at <root>/scenarios.
    return Path(__file__).resolve().parents[2] / "scenarios"


def _cmd_list() -> int:
    for scenario in list_scenarios(_scenarios_root()):
        print(f"{scenario.id}  {scenario.title}")
        for tech in scenario.techniques:
            print(
                f"  {tech.attack:<12} [{tech.domain.value:<7}] "
                f"{tech.detection.name} (expect {tech.detection.expect.value})"
            )
    return 0


def _print_run(run: RunResult) -> None:
    for result in run.results:
        mark = "ok  " if result.passed else "FAIL"
        fired = "fired" if result.fired else "silent"
        print(
            f"{mark}  {result.attack:<12} {result.detection:<34} "
            f"expect {result.expect.value:<6} -> {fired}"
        )
    passed = sum(1 for r in run.results if r.passed)
    print(f"\n{passed}/{len(run.results)} techniques behaved as expected")


def _cmd_run(args: argparse.Namespace) -> int:
    scenario = load_scenario(_scenarios_root(), args.scenario)
    client = SplunkClient(SplunkConfig(password=args.splunk_password))
    client.wait_ready()
    run = run_scenario(scenario, client, args.mode)
    _print_run(run)
    if args.report is not None:
        args.report.write_text(render_html(run), encoding="utf-8")
        print(f"wrote {args.report}")
    if args.layer is not None:
        args.layer.write_text(navigator_layer(run), encoding="utf-8")
        print(f"wrote {args.layer}")
    return 0 if run.passed else 1


def _cmd_coverage(args: argparse.Namespace) -> int:
    scenarios = list_scenarios(_scenarios_root())
    client = SplunkClient(SplunkConfig(password=args.splunk_password))
    client.wait_ready()
    runs = [
        run_scenario(scenario, client, args.mode, slot=i) for i, scenario in enumerate(scenarios)
    ]
    for run in runs:
        passed = sum(1 for r in run.results if r.passed)
        print(f"{run.scenario_id:<22} {passed}/{len(run.results)} techniques as expected")
    if args.report is not None:
        args.report.write_text(render_overview(runs), encoding="utf-8")
        print(f"wrote {args.report}")
    if args.layer is not None:
        args.layer.write_text(navigator_layer_combined(runs), encoding="utf-8")
        print(f"wrote {args.layer}")
    return 0 if all(run.passed for run in runs) else 1


def _cmd_forward(args: argparse.Namespace) -> int:
    client = SplunkClient(SplunkConfig(password=args.splunk_password))
    client.wait_ready()
    print(
        f"forwarding Sysmon-for-Linux events from {args.container} -> host index (Ctrl-C to stop)"
    )
    forward(client, container=args.container)
    return 0


def _cmd_build_app(args: argparse.Namespace) -> int:
    scenarios = list_scenarios(_scenarios_root())
    out = build_app(scenarios, args.out)
    count = render_savedsearches(scenarios).count("[purpleloop - ")
    print(f"wrote Splunk app to {out} ({count} detection alerts)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="purpleloop")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="show scenarios and their techniques")
    run = sub.add_parser("run", help="run a scenario through the loop")
    run.add_argument("--scenario", required=True)
    run.add_argument("--mode", choices=["fixture", "live"], default="fixture")
    run.add_argument("--report", type=Path, help="write the coverage HTML here")
    run.add_argument("--layer", type=Path, help="write the ATT&CK Navigator layer here")
    run.add_argument("--splunk-password", default="changeme")
    cov = sub.add_parser("coverage", help="run every scenario and write a combined view")
    cov.add_argument("--mode", choices=["fixture", "live"], default="fixture")
    cov.add_argument("--report", type=Path, help="write the combined coverage HTML here")
    cov.add_argument("--layer", type=Path, help="write the combined Navigator layer here")
    cov.add_argument("--splunk-password", default="changeme")
    app = sub.add_parser("build-app", help="generate the installable Splunk app from the scenarios")
    app.add_argument("--out", type=Path, default=Path("purpleloop_app"))
    fwd = sub.add_parser("forward", help="forward victim Sysmon-for-Linux events to Splunk (live)")
    fwd.add_argument("--container", default="pl-victim")
    fwd.add_argument("--splunk-password", default="changeme")

    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            return _cmd_list()
        if args.command == "coverage":
            return _cmd_coverage(args)
        if args.command == "build-app":
            return _cmd_build_app(args)
        if args.command == "forward":
            return _cmd_forward(args)
        return _cmd_run(args)
    except ScenarioError as exc:
        print(f"scenario error: {exc}", file=sys.stderr)
        return 2
    except SplunkError as exc:
        print(f"splunk error: {exc}", file=sys.stderr)
        print("is the lab up? cd lab && docker compose up -d", file=sys.stderr)
        return 2
    except EmulationError as exc:
        print(f"emulation error: {exc}", file=sys.stderr)
        print("is the victim provisioned with the atomics? (live mode only)", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
