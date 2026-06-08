# purpleloop

A closed-loop purple-team detection lab. It emulates an ATT&CK technique, captures
the host and network telemetry the attack produces, ships it to Splunk, replays the
detections, and reports which ones fired. The whole loop runs on one machine.

Most of a detection portfolio proves a rule fires on traffic you handed it. This
proves something harder: run the attack, collect whatever it actually generated, and
measure how much of it the detections caught. Coverage you can rerun, not coverage
you claim.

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
uv run purpleloop run --scenario linux-discovery --mode fixture
uv run purpleloop run --scenario linux-discovery --mode live
uv run purpleloop report --out coverage.html
```

## Roadmap

- **Phase 1 (here): foundation.** Repo, lab compose, orchestrator skeleton with the five
  stages, the Splunk HEC/REST client, the scenario model, one scenario end to end in
  fixture mode, CI that boots Splunk in Docker and validates.
- **Phase 2: live loop.** Wire Atomic Red Team into the victim, capture host + network
  telemetry from a real run, and prove a scenario in live mode.
- **Phase 3: scenarios.** Full recon -> C2 -> exfil chains, not isolated techniques, with
  detections on both the host and network side. Fold in the Flipper as a physical vector.
- **Phase 4: coverage.** Combined host + network ATT&CK Navigator layer, gap reporting,
  and a portfolio view of what the lab catches and what it misses.

## Status

Phase 1, in progress. See `docs/ARCHITECTURE.md`.

## License

MIT.
