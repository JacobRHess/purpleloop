# Architecture

The repository is organised around one loop. A scenario names ATT&CK techniques; the
orchestrator runs each one through five stages and records, per technique and per
telemetry domain (host, network), whether a detection fired.

```
            scenarios/<id>/scenario.yaml
                       |
                       |  load_scenario()
                       v
                  Scenario[Technique]
                       |
        live mode      |          fixture mode
   emulate on victim   |     replay committed telemetry
   + capture sensors   |     into Splunk over HEC
                       v
              Splunk (indexes: host, zeek, suricata)
                       |
                       |  run each Technique's detection search (REST)
                       v
                 RunResult[TechniqueResult]
                       |
                       |  render()
                       v
        coverage.html  +  attack-navigator-layer.json
```

A "detection fired" is the only signal the loop trusts: the detection's saved search,
run over the run's time window, returned at least one result. Whether the telemetry was
captured live or replayed from a fixture does not change how it is judged.

## The five stages

1. **emulate** (live only) runs a technique's Atomic Red Team test inside the victim
   container (`docker exec`). Fixture mode skips this.
2. **collect** (live only) marks the run window and lets the sensors flush. Zeek,
   Suricata and Sysmon-for-Linux already stream into Splunk via monitor inputs, so this
   stage is mostly a barrier plus a host-log pull where a monitor input is not enough.
3. **ingest** posts telemetry to Splunk over HEC. Live mode uses it for host logs that
   are not file-monitored; fixture mode uses it for everything, replaying the committed
   JSONL stamped into a per-scenario time window so each detection only sees its own run's
   events, never another scenario sharing the same index.
4. **detect** converts the technique's Sigma rule to SPL (`sigma.py`), runs it over the run
   window via the REST API, and records the hit count. Detections whose logic needs
   aggregation Sigma does not express stay as native `.spl` and are run as-is.
5. **report** turns the per-technique results into a coverage page and an ATT&CK
   Navigator layer, scored by host and network coverage.

## Components

| Path | Role |
|------|------|
| `src/purpleloop/models.py` | Typed scenario model loaded from YAML: `Scenario`, `Technique`, `Detection`. Validates ATT&CK ids and that every path stays in the repo. |
| `src/purpleloop/splunk.py` | `SplunkClient`: HEC event posting and REST search, no SDK. Adapted from the bots-hunts harness pattern. |
| `src/purpleloop/emulate.py` | Runs an Atomic Red Team test in the victim container; returns the command(s) executed and the run window. |
| `src/purpleloop/loop.py` | Orchestrates a scenario run across the five stages in either mode; returns a `RunResult`. |
| `src/purpleloop/sigma.py` | Converts a detection's Sigma rule to Splunk SPL, mapping each logsource to its index and sourcetype. |
| `src/purpleloop/report.py` | Renders the coverage HTML and the Navigator layer from a `RunResult`. |
| `src/purpleloop/app.py` | Generates an installable Splunk app from the scenarios: each detection as a scheduled saved-search alert, plus a coverage dashboard. |
| `src/purpleloop/cli.py` | `purpleloop list`, `run`, `coverage`, `build-app`, and `forward` (`run`/`coverage` write `--report` HTML and `--layer` Navigator). |
| `lab/docker-compose.yml` | Splunk + Zeek + Suricata + Linux victim. |
| `lab/splunk/` | indexes, HEC and monitor inputs, and `props.conf` (JSON field extraction). |
| `scenarios/<id>/` | `scenario.yaml`, detection searches, and a telemetry `fixture.jsonl`. |

## Scenario format

```yaml
# scenarios/linux-discovery/scenario.yaml
id: linux-discovery
title: Linux host and account discovery
techniques:
  - attack: T1087.001            # Account Discovery: Local Account
    atomic: "T1087.001-1"        # Atomic Red Team test id (live mode)
    domain: host                 # host | network
    detection:
      name: linux_local_account_enumeration
      search: detections/local_account_enum.yml   # Sigma rule, or a .spl for raw SPL
      expect: fires              # fires | silent
    fixture: fixtures/local_account_enum.jsonl
```

The model treats this as untrusted input: ATT&CK ids are format-checked, every
referenced path is resolved and required to live inside the repo, and `domain`/`expect`
are closed enums. This is the same posture as the `flipperdetect` manifest loader.

## Adding a scenario

1. Create `scenarios/<id>/scenario.yaml`, where `id` matches the directory name.
2. Write the detection as a Sigma rule at `detections/<name>.yml` (or a native
   `detections/<name>.spl` if the logic needs aggregation Sigma cannot express), and a
   telemetry fixture at `fixtures/<name>.jsonl` (one JSON event per line, with flat fields
   matching what a Splunk TA would normalise, e.g. `src_ip`, `CommandLine`). A scenario can
   reuse another scenario's detection by relative path; the benign baseline does this.
3. Set `expect: fires` for a detection that should trigger, or `silent` for a benign case.
   Use the `index` override for a non-default sourcetype (the Suricata scenario does).
4. `uv run pytest` checks it loads; `purpleloop coverage --mode fixture` runs it against
   the lab. CI replays every scenario against real Splunk, so a new one is validated on
   push, and `purpleloop build-app` picks up any `fires` detection as an alert.

## Reuse from the portfolio

This project deliberately stands on the existing portfolio rather than rebuilding it:

- The **Splunk-in-Docker + HEC ingestion + REST search-and-assert** pattern is lifted
  from `splunk-bots-hunts` (`harness/ingest_fixtures.py`, `run_detections.py`,
  `docker/compose.yml`).
- The **Zeek + Suricata sensor lab** and the per-case detection structure come from
  `detlab` (`lab/docker-compose.yml`, `cases/*/detection/`).
- The **fixture-origin discipline** (a replay proves the logic, a real capture proves it
  survives contact) is the `flipperdetect` idea applied to telemetry.
- Network detections themselves can be pulled from `detlab` and `netdetect`; host
  detections from `splunk-bots-hunts`.

## CI

CI runs two workflows.

The **ci** workflow has a **static** job (ruff, mypy, bandit, pip-audit, and the unit
tests with a coverage gate: model loading, the Splunk client with the network faked, loop
orchestration against a fake backend, report rendering) and a **validate** job that boots
Splunk in Docker, replays every scenario's fixture over HEC, runs the detections, and
uploads the coverage report. The validate job gates the build: every scenario must
ingest, extract its fields, and behave as declared (the attack scenarios fire, the benign
baseline stays silent), which checks the fixture loop against a real engine. It also
builds the generated Splunk app, mounts it, and verifies the detections register as
scheduled saved searches, so the app is confirmed to install. Live emulation is not run in
CI; it is the operator's loop.

The **security** workflow audits the GitHub Actions workflows with `zizmor` and scans the
git history for secrets with `gitleaks`, complementing the `bandit` and `pip-audit` run in
static. Third-party actions are pinned to commit SHAs and checkouts set
`persist-credentials: false`.

## Why Linux-first

A real Windows victim gives the richest host telemetry, but it costs RAM, a licence, and
fiddly orchestration. Starting Linux-only keeps the entire lab in Docker and reproducible
by anyone who clones it, which matters more for a portfolio than Windows coverage on day
one. Sysmon-for-Linux still produces process, network and file host events to detect on. A
Windows victim is a later addition behind the same orchestrator, since the loop only cares
that telemetry lands in Splunk.
