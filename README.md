# purpleloop

[![CI](https://github.com/JacobRHess/purpleloop/actions/workflows/ci.yml/badge.svg)](https://github.com/JacobRHess/purpleloop/actions/workflows/ci.yml)

A closed-loop purple-team detection lab. It emulates an ATT&CK technique, captures
the host and network telemetry the attack produces, ships it to Splunk, replays the
detections, and reports which ones fired. The whole loop runs on one machine.

I run the attack, collect whatever telemetry it actually generates, and measure how
much of it my detections catch. Every run regenerates that coverage from live results,
so I can rerun it on demand.

![Lab coverage report: every detection firing as expected, zero gaps](docs/img/coverage.png)

The page above is the actual coverage report from a CI run. Every push boots Splunk in
Docker and replays every scenario through it, so the report comes from a real run.

## Results

- **10 scenarios across 9 ATT&CK tactics** (initial access → exfiltration), on host
  (Sysmon-for-Linux), network (Zeek), and IDS (Suricata) telemetry.
- **Replayed against a real Splunk on every push** — the CI `validate` job boots Splunk in
  Docker and asserts every detection behaves; a benign baseline confirms no false positives.
- **Live emulation works end to end** — a real Atomic Red Team test fires the detection
  through Sysmon-for-Linux:

```text
$ purpleloop run --scenario linux-discovery --mode live
ok    T1087.001    linux_local_account_enumeration    expect fires  -> fired
1/1 techniques behaved as expected
```

## The loop

```
  emulate  ->  collect   ->  ingest   ->  detect   ->  report
 (Atomic     (Sysmon-for-  (HEC into   (replay      (per-technique
  Red Team    Linux +       Splunk)     Splunk        host + network
  on the      Zeek +                    searches)     coverage +
  victim)     Suricata)                               Navigator layer)
```

Every scenario is one or more ATT&CK techniques. A run records, per technique,
whether the host detection fired, whether the network detection fired, or whether it
was a gap. That record is the product.

## What is in the box

- **lab/** a Docker lab: Splunk (free tier), Zeek and Suricata network sensors, and a
  Linux victim running Sysmon-for-Linux and auditd.
- **src/purpleloop/** the orchestrator (Python, `uv`): drives the five stages, talks to
  Splunk over HEC and REST, and emits the coverage report.
- **scenarios/** ATT&CK techniques as code: an emulation spec, the detection(s) that
  should catch it, and a telemetry fixture for CI.
- **Coverage report + ATT&CK Navigator layer** generated from the run results.
- **A deployable Splunk app** (`purpleloop build-app`) generated from the scenarios: each
  detection as a scheduled alert, plus a coverage dashboard, installable into Splunk.

## Two modes

- **live** brings the lab up, runs the Atomic Red Team test on the victim, captures the
  real telemetry, and validates against it. This is the purple-team loop.
- **fixture** replays committed telemetry into Splunk and validates the detections
  against it. No victim needed, so this is what CI runs on every push.

A scenario records which telemetry it has, the same way `flipperdetect` marks a fixture
synthetic or hardware: a fixture replay proves the detection logic; a live run proves it
survives the real attack.

## Quickstart

```bash
uv sync --extra dev
uv run pytest                      # offline: models, report, detection logic

# bring the lab up (Docker)
cd lab && docker compose up -d

uv run purpleloop list             # scenarios and their ATT&CK techniques
uv run purpleloop run --scenario linux-discovery --mode fixture \
  --report coverage.html --layer coverage.json
uv run purpleloop coverage --mode fixture \
  --report overview.html --layer overview.json   # every scenario, one combined view
uv run purpleloop build-app --out purpleloop_app # detections as a deployable Splunk app
# live mode runs the real attack on the victim (see docs/PHASE3.md)
```

## Roadmap

- **Phase 1: foundation.** Repo, lab compose, the scenario model, one scenario, the
  `list` command, and the static CI gate. Done.
- **Phase 2: the loop.** The Splunk HEC/REST client, a fixture-mode run that ingests the
  telemetry, runs the detection, and records what fired, plus the coverage HTML and the
  ATT&CK Navigator layer. Done. A Splunk-in-Docker validate job replays every scenario
  against a real Splunk on each push and gates the build.
- **Phase 3: live emulation (working).** A scenario has run end to end in `--mode live`:
  the real Atomic Red Team test fires in the systemd victim, Sysmon-for-Linux feeds Splunk
  via `purpleloop forward`, and the detection fires in the emulation window. Still ahead:
  more atomics wired to scenarios, the Flipper as a physical vector, and full
  recon -> C2 -> exfil chains. The setup and recipe are in [`docs/PHASE3.md`](docs/PHASE3.md).
- **Phase 4: coverage at scale.** A combined host + network Navigator layer across all
  scenarios, gap reporting, and a portfolio view of what the lab catches and misses.

## Status

The loop runs in fixture mode across ten scenarios spanning initial access, discovery,
persistence, privilege escalation, defense evasion, lateral movement, collection, C2, and
exfiltration, on host (Sysmon-for-Linux), network (Zeek), and IDS (Suricata) telemetry,
and it renders a per-run and a combined lab-wide coverage page plus an ATT&CK Navigator
layer. One scenario is a benign baseline that must stay silent, so the suite checks for
false positives as well as catches. A CI `validate` job boots real Splunk in Docker on
every push and replays all ten scenarios through it: they ingest over HEC, get their
fields extracted via `props.conf`, and behave as declared, so each commit checks the
fixture loop against a real engine. A separate `security` workflow audits the GitHub Actions workflows
with zizmor and scans for committed secrets with gitleaks. Live mode (`--mode live`) has
also run end to end on a real lab: a real Atomic Red Team test fires the detection through
Sysmon-for-Linux. See `docs/ARCHITECTURE.md` and `docs/PHASE3.md`.

## License

MIT.
