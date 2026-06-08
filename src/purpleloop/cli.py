"""`purpleloop` command.

purpleloop list                          scenarios and their ATT&CK techniques
purpleloop run --scenario ID [--mode]    run the loop (live | fixture)   [Phase 2]
purpleloop report [--out PATH]           write the coverage report        [Phase 2]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from purpleloop.models import ScenarioError, list_scenarios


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="purpleloop")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="show scenarios and their techniques")
    run = sub.add_parser("run", help="run a scenario through the loop (Phase 2)")
    run.add_argument("--scenario", required=True)
    run.add_argument("--mode", choices=["live", "fixture"], default="fixture")
    rep = sub.add_parser("report", help="write the coverage report (Phase 2)")
    rep.add_argument("--out", type=Path, default=Path("coverage.html"))

    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            return _cmd_list()
    except ScenarioError as exc:
        print(f"scenario error: {exc}", file=sys.stderr)
        return 2

    print(
        f"'{args.command}' is the live loop, which lands in Phase 2. "
        "See docs/ARCHITECTURE.md for the design.",
        file=sys.stderr,
    )
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
