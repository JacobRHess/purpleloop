# Victim image for live emulation (Phase 3).
#
# Provisions the toolchain emulate.py drives over `docker exec`: PowerShell,
# Invoke-AtomicRedTeam and the atomics, plus Sysmon-for-Linux for host telemetry.
#
# Opt-in: the default lab/docker-compose.yml victim is a bare Ubuntu so a plain
# `docker compose up` still works for fixture mode. Point the victim service at
# `build: ./victim` to use this. NOT yet built and validated end to end; see
# docs/PHASE3.md for the open problems (eBPF in a container, telemetry schema).
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

# Microsoft package repo, for PowerShell and Sysmon-for-Linux.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        curl ca-certificates gnupg apt-transport-https procps \
    && curl -sSL https://packages.microsoft.com/keys/microsoft.asc \
        | gpg --dearmor -o /usr/share/keyrings/microsoft.gpg \
    && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/microsoft.gpg] https://packages.microsoft.com/ubuntu/24.04/prod noble main" \
        > /etc/apt/sources.list.d/microsoft-prod.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends powershell sysmonforlinux \
    && rm -rf /var/lib/apt/lists/*

# The Atomic Red Team harness emulate.py invokes, plus the atomic tests themselves.
RUN pwsh -NoProfile -Command \
        "Install-Module -Name Invoke-AtomicRedTeam -Scope AllUsers -Force; \
         Install-AtomicRedTeam -getAtomics -Force"

COPY sysmon-config.xml /etc/sysmon-config.xml

CMD ["sleep", "infinity"]
