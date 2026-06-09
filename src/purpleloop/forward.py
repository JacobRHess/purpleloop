"""Forward Sysmon-for-Linux events from the victim into Splunk (Phase 3 live mode).

Sysmon-for-Linux logs ProcessCreate (and other) events to the victim's journal as XML.
This reads them over `docker exec ... journalctl` and HEC-posts them to the host index in
the flat `sysmon:linux` schema the detections expect (EventID, Image, CommandLine, User).

`parse_sysmon_event` is unit-tested. The journald wiring (the syslog identifier, and
whether Sysmon's eBPF loads at all under the container kernel) is the part to confirm on a
live lab; see docs/PHASE3.md. Field extraction is regex-based on purpose: no XML parser is
run over event data coming off the wire.
"""

from __future__ import annotations

import re
import subprocess  # nosec B404
from collections.abc import Iterator
from typing import Any

from purpleloop.splunk import SplunkClient

_EVENTID_RE = re.compile(r"<EventID>(\d+)</EventID>")
_DATA_RE = re.compile(r'<Data Name="([^"]+)">([^<]*)</Data>')
# The fields the host detections actually use. Everything else is dropped to stay close to
# the committed fixture schema.
_KEEP = ("Image", "CommandLine", "User", "CurrentDirectory", "ParentImage", "ParentCommandLine")


def parse_sysmon_event(raw: str) -> dict[str, Any] | None:
    """Turn one Sysmon-for-Linux XML event into a flat sysmon:linux dict, or None."""
    match = _EVENTID_RE.search(raw)
    if match is None:
        return None
    event: dict[str, Any] = {"sourcetype": "sysmon:linux", "EventID": int(match.group(1))}
    data = dict(_DATA_RE.findall(raw))
    for key in _KEEP:
        if key in data:
            event[key] = data[key]
    return event


def _journal_lines(container: str) -> Iterator[str]:
    argv = ["docker", "exec", container, "journalctl", "-f", "-o", "cat", "-t", "Sysmon"]
    proc = subprocess.Popen(  # noqa: S603 - fixed argv, container name only  # nosec B603
        argv, stdout=subprocess.PIPE, text=True
    )
    if proc.stdout is None:  # pragma: no cover - Popen with PIPE always sets stdout
        return
    yield from proc.stdout


def forward(client: SplunkClient, container: str = "pl-victim", index: str = "host") -> None:
    """Tail the victim's Sysmon journal and post each event to Splunk. Blocks until the
    stream ends (or the caller interrupts)."""
    for line in _journal_lines(container):
        event = parse_sysmon_event(line)
        if event is not None:
            client.post_events([event], index=index)
