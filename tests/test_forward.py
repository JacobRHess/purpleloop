"""Sysmon-for-Linux event parsing. No Docker, no Splunk."""

from __future__ import annotations

from datetime import UTC

from purpleloop import forward as forward_mod
from purpleloop.forward import forward, parse_sysmon_event

# A ProcessCreate (EventID 1) record as Sysmon-for-Linux writes it to the journal.
_PROCESS_CREATE = (
    '<Event><System><Provider Name="Linux-Sysmon"/><EventID>1</EventID></System>'
    '<EventData><Data Name="RuleName">-</Data>'
    '<Data Name="UtcTime">2026-06-09 17:51:27.273</Data>'
    '<Data Name="Image">/usr/bin/cat</Data>'
    '<Data Name="CommandLine">cat /etc/passwd</Data>'
    '<Data Name="User">analyst</Data></EventData></Event>'
)


def test_parse_process_create():
    event = parse_sysmon_event(_PROCESS_CREATE)
    assert event is not None
    assert event["sourcetype"] == "sysmon:linux"
    assert event["EventID"] == 1
    assert event["Image"] == "/usr/bin/cat"
    assert event["CommandLine"] == "cat /etc/passwd"
    assert event["User"] == "analyst"
    # RuleName is dropped: not a field the detections use
    assert "RuleName" not in event


def test_parse_stamps_event_time_from_utctime():
    from datetime import datetime

    event = parse_sysmon_event(_PROCESS_CREATE)
    assert event is not None
    expected = datetime(2026, 6, 9, 17, 51, 27, 273000, tzinfo=UTC).timestamp()
    assert event["_time"] == expected


def test_parse_non_event_returns_none():
    assert parse_sysmon_event("systemd[1]: Started something unrelated") is None


def test_forward_posts_parsed_events_and_skips_noise(monkeypatch):
    posted: list[tuple[list[dict], str]] = []

    class FakeClient:
        def post_events(self, events, index):
            posted.append((events, index))
            return len(events)

    lines = [_PROCESS_CREATE, "systemd[1]: unrelated noise", _PROCESS_CREATE]
    monkeypatch.setattr(forward_mod, "_journal_lines", lambda container: iter(lines))
    forward(FakeClient(), container="pl-victim", index="host")

    assert len(posted) == 2  # two valid events; the noise line is skipped
    assert posted[0][1] == "host"
    assert posted[0][0][0]["Image"] == "/usr/bin/cat"


def test_parsed_event_matches_detection_schema():
    # The discovery detection keys on EventID=1 + a lowercased CommandLine match; the
    # parsed event must carry those so a live run fires the same detection as the fixture.
    event = parse_sysmon_event(_PROCESS_CREATE)
    assert event is not None
    assert "/etc/passwd" in event["CommandLine"].lower()
