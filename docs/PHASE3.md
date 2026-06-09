# Phase 3: live emulation

Fixture mode replays committed telemetry. Live mode runs the real attack and detects on
the telemetry the lab's sensors actually produce: `emulate.py` shells into the victim with
`Invoke-AtomicTest`, and `run_live` windows the detection to the emulation.

## Status: working

Live mode has run end to end on real Docker (Docker Desktop, WSL2 kernel 6.6.114). The
`linux-discovery` scenario, in `--mode live`, fired its real Atomic Red Team test in the
victim, Sysmon-for-Linux captured the process events, `purpleloop forward` shipped them to
Splunk, and the detection fired in the emulation window:

```
ok    T1087.001    linux_local_account_enumeration    expect fires  -> fired
```

## How live mode runs

```bash
cd lab
docker compose -f docker-compose.yml -f docker-compose.live.yml up -d --build
# wait for Splunk to be healthy (docker inspect --format '{{.State.Health.Status}}' pl-splunk)

# start Sysmon-for-Linux inside the (systemd) victim
docker exec pl-victim sysmon -accepteula -i /etc/sysmon-config.xml

# bridge the victim's Sysmon journal into Splunk (leave running)
uv run purpleloop forward --splunk-password "$SPLUNK_PASSWORD"

# run a scenario for real
uv run purpleloop run --scenario linux-discovery --mode live \
  --splunk-password "$SPLUNK_PASSWORD"
```

If a native Splunk already owns 8088/8089, set `PL_HEC_PORT` / `PL_API_PORT` (and the
matching `PL_*_PORT` on the compose) to run the lab on other ports.

## What made it work

- **The victim runs as a systemd container** (`/sbin/init` PID 1, privileged, cgroup fs
  mounted). Sysmon-for-Linux is a systemd service writing to journald, so without systemd
  it only prints `systemctl: not found`. The WSL2 kernel itself supports Sysmon's eBPF.
- **`forward` stamps each event with Sysmon's `UtcTime`**, not the time it happens to post,
  so events land in the right detection window.
- **`forward` follows only new journal events** (`-n 0`); replaying the backlog would post
  a flood and miss the live window.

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

`forward` reads the victim's Sysmon journal over `docker exec ... journalctl` and posts
each event to the `host` index as `sysmon:linux`. The network sensors (Zeek, Suricata) and
emulation do not need systemd; only the Sysmon host-telemetry path does.

Emulation (`docker exec pl-victim ... Invoke-AtomicTest`) and the network sensors do not
need systemd; only the Sysmon host-telemetry path does.
