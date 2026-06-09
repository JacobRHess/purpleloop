# Phase 3: live emulation

Fixture mode replays committed telemetry. Live mode runs the real attack and detects on
the telemetry the lab's sensors actually produce. The orchestrator already exists:
`emulate.py` shells into the victim with `Invoke-AtomicTest`, and `run_live` windows the
detection to the emulation. What it needs is a provisioned victim. This is the plan and
the honest current state.

## Status

- `emulate` / `run_live`: written and unit-tested with the subprocess faked. Done.
- Victim provisioning (`lab/victim/Dockerfile`): authored, **not yet built and run end to
  end**. This is the open task.
- A live scenario firing against real Splunk: not done. That run is the validation step,
  and it needs the lab up on a real machine, so it is not something CI can prove.

## The live path

1. `purpleloop run --scenario <id> --mode live` calls `emulate(technique)`.
2. `emulate` runs `docker exec pl-victim pwsh -c "Invoke-AtomicTest <T> -TestNumbers <n>"`.
3. The atomic executes on the victim; Sysmon-for-Linux (host) and Zeek/Suricata (network)
   observe it.
4. The sensors stream into Splunk; `run_live` waits for the window's telemetry, then runs
   the detection scoped to the emulation window.

## Victim provisioning

`lab/victim/Dockerfile` installs PowerShell + Invoke-AtomicRedTeam + the atomics (so step
2 works) and Sysmon-for-Linux (so step 3 produces host telemetry). It is opt-in: the
default `docker-compose.yml` victim is a bare Ubuntu, so a plain `docker compose up` still
works for fixture mode. To use live mode, point the victim service at the build:

```yaml
  victim:
    build: ./victim
    container_name: pl-victim
    cap_add:
      - SYS_PTRACE
```

## Open problems (why this is not green yet)

1. **Sysmon-for-Linux in a container.** It uses eBPF and needs kernel access the default
   container does not have (privileged mode or specific capabilities, plus a matching host
   kernel). On Docker Desktop that is the LinuxKit VM kernel. Working this out is the main
   task on the box.
2. **Telemetry schema.** The fixtures use a flat `sysmon:linux` JSON schema (`EventID`,
   `Image`, `CommandLine`, `User`). Real Sysmon-for-Linux emits a different shape, so a
   small forwarder has to normalise its output to that schema (the same lesson as the Zeek
   `id.orig_h` -> `src_ip` flattening already in the fixtures) before HEC-posting it to the
   `host` index.
3. **Forwarding.** Either a Splunk Universal Forwarder on the victim or a HEC-posting tail
   script bridges the sensor output into Splunk.

None of these are blockers in principle, but none are validated, so live mode stays
honestly marked as in progress until a scenario fires end to end on a real lab.
