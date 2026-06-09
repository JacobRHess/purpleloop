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
        curl ca-certificates gnupg apt-transport-https procps git \
    && curl -sSL https://packages.microsoft.com/keys/microsoft.asc \
        | gpg --dearmor -o /usr/share/keyrings/microsoft.gpg \
    && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/microsoft.gpg] https://packages.microsoft.com/ubuntu/24.04/prod noble main" \
        > /etc/apt/sources.list.d/microsoft-prod.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends powershell sysmonforlinux \
    && rm -rf /var/lib/apt/lists/*

# Invoke-AtomicTest (the cmdlet emulate.py calls) ships in the Invoke-AtomicRedTeam module;
# powershell-yaml is what it uses to read the atomics. Install-PSResource is used because
# the older Install-Module needs the NuGet provider, which will not bootstrap in the build.
RUN pwsh -NoProfile -Command \
        "Install-PSResource -Name Invoke-AtomicRedTeam,powershell-yaml -TrustRepository -Quiet"

# The atomic tests themselves, placed at Invoke-AtomicTest's default Linux path so a plain
# `Invoke-AtomicTest <T> -TestNumbers <n>` finds them.
RUN git clone --depth 1 https://github.com/redcanaryco/atomic-red-team /tmp/art \
    && mkdir -p /root/AtomicRedTeam \
    && mv /tmp/art/atomics /root/AtomicRedTeam/atomics \
    && rm -rf /tmp/art

COPY sysmon-config.xml /etc/sysmon-config.xml

# NOTE: Sysmon-for-Linux needs systemd + journald, which this plain container lacks. To
# capture host telemetry live the victim must run as a systemd container (or use a
# foreground eBPF tracer). See docs/PHASE3.md. Emulation (docker exec ... Invoke-AtomicTest)
# does not need systemd.
CMD ["sleep", "infinity"]
