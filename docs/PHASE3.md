# Phase 3: live emulation

Fixture mode replays committed telemetry. Live mode runs the real attack and detects on
the telemetry the lab's sensors actually produce. The orchestrator already exists:
`emulate.py` shells into the victim with `Invoke-AtomicTest`, and `run_live` windows the
detection to the emulation. What it needs is a provisioned victim. This is the plan and
the honest current state.

## Status

- `emulate` / `run_live`: written and unit-tested with the subprocess faked. Done.
- Victim provisioning (`lab/victim/Dockerfile` + `docker-compose.live.yml`): authored.
- Telemetry bridge (`purpleloop forward`): authored, with the event parser unit-tested.
- **Not yet built and run end to end.** That run needs Docker on a real machine (CI cannot
  prove it), so it is the validation step that remains.

## Prerequisites (the machine that runs the lab)

A working Docker engine. On Windows that means Docker Desktop with the WSL2 backend, which
needs hardware virtualization enabled in firmware. As an administrator:

```powershell
wsl --install                       # installs WSL2; reboot when it asks
winget install -e --id Docker.DockerDesktop
# start Docker Desktop once, accept the licence, wait for the whale to settle
docker version                      # both client and server should report
```

If `docker version` shows no server, enable virtualization (VT-x / AMD-V) in BIOS and make
sure the "Virtual Machine Platform" Windows feature is on.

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
works for fixture mode. `docker-compose.live.yml` is the overlay that builds the victim and
runs it privileged.

## Running it

With Docker up:

```bash
cd lab
docker compose -f docker-compose.yml -f docker-compose.live.yml up -d --build
# wait for Splunk to be healthy (docker inspect --format '{{.State.Health.Status}}' pl-splunk)

# start Sysmon-for-Linux inside the victim (needs the privileged overlay)
docker exec pl-victim sysmon -accepteula -i /etc/sysmon-config.xml

# in one terminal, bridge the victim's Sysmon journal into Splunk
uv run purpleloop forward --splunk-password "$SPLUNK_PASSWORD"

# in another, run a scenario for real
uv run purpleloop run --scenario linux-discovery --mode live \
  --splunk-password "$SPLUNK_PASSWORD"
```

`forward` reads the victim's Sysmon journal over `docker exec ... journalctl` and posts
each event to the `host` index as `sysmon:linux`. `purpleloop forward --help` for options.

## What still needs the live box

The pieces are built; what is unproven needs a Docker host to confirm:

1. **Sysmon-for-Linux actually loading.** It uses eBPF and needs kernel access (hence the
   privileged overlay) plus a matching host kernel. On Docker Desktop that is the LinuxKit
   VM kernel, which may or may not carry the BTF/eBPF support Sysmon wants. If it will not
   load, the victim needs to run on a real Linux host or VM instead. This is the main risk.
2. **The journal identifier.** `forward` tails `journalctl ... -t Sysmon`; the exact syslog
   identifier Sysmon-for-Linux writes under should be confirmed on the box (adjust the
   `-t` value if events do not appear). The event parser itself is unit-tested against the
   real XML shape.
3. **First-run tuning.** Atomic tests vary in what they spawn; the discovery scenario
   (`cat /etc/passwd`, `getent passwd`) is the simplest to confirm the loop with first.

None of these are blockers in principle, but none are validated, so live mode stays
honestly marked as in progress until a scenario fires end to end on a real lab.
