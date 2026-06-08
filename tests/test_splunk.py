"""SplunkClient request building and response parsing, with the network faked."""

from __future__ import annotations

import json

import pytest

from purpleloop.splunk import SplunkClient, SplunkError


class FakeResp:
    def __init__(self, status: int = 200, payload: object = None, text: str = "") -> None:
        self.status_code = status
        self._payload = payload
        self.text = text

    def json(self) -> object:
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class FakeSession:
    def __init__(self) -> None:
        self.verify = True
        self.calls: list[tuple[str, str, dict]] = []
        self.next: FakeResp | None = None

    def post(self, url, **kw):
        self.calls.append(("post", url, kw))
        return self.next

    def get(self, url, **kw):
        self.calls.append(("get", url, kw))
        return self.next


def _client(resp: FakeResp) -> tuple[SplunkClient, FakeSession]:
    client = SplunkClient()
    session = FakeSession()
    session.next = resp
    client._session = session  # type: ignore[assignment]
    return client, session


def test_search_prefixes_search_and_filters_non_dicts():
    client, session = _client(FakeResp(payload={"results": [{"a": "1"}, {"a": "2"}, "junk"]}))
    rows = client.search("index=host foo")
    assert rows == [{"a": "1"}, {"a": "2"}]
    assert session.calls[-1][2]["data"]["search"].startswith("search index=host")


def test_search_keeps_a_leading_pipe():
    client, session = _client(FakeResp(payload={"results": []}))
    client.search("| tstats count where index=host")
    assert session.calls[-1][2]["data"]["search"].startswith("| tstats")


def test_search_non_200_raises():
    client, _ = _client(FakeResp(status=503, text="boom"))
    with pytest.raises(SplunkError, match="search returned 503"):
        client.search("index=host")


def test_post_events_builds_envelopes_and_counts():
    client, session = _client(FakeResp(status=200))
    sent = client.post_events(
        [{"_time": 1, "sourcetype": "sysmon:linux", "CommandLine": "x"}], index="host"
    )
    assert sent == 1
    envelope = json.loads(session.calls[-1][2]["data"])
    assert envelope["index"] == "host"
    assert envelope["event"]["CommandLine"] == "x"
    assert envelope["time"] == 1
    assert envelope["sourcetype"] == "sysmon:linux"


def test_post_events_non_200_raises():
    client, _ = _client(FakeResp(status=400, text="bad"))
    with pytest.raises(SplunkError, match="HEC returned 400"):
        client.post_events([{"a": 1}], index="host")


def test_count_parses_tstats():
    client, _ = _client(FakeResp(payload={"results": [{"count": "5"}]}))
    assert client.count("host") == 5


def test_count_empty_returns_zero():
    client, _ = _client(FakeResp(payload={"results": []}))
    assert client.count("host") == 0


def test_wait_for_count_returns_when_reached():
    client, _ = _client(FakeResp(payload={"results": [{"count": "3"}]}))
    client.wait_for_count("host", expected=2, timeout=1.0, poll=0.01)


def test_wait_for_count_times_out_quietly():
    client, _ = _client(FakeResp(payload={"results": [{"count": "0"}]}))
    client.wait_for_count("host", expected=5, timeout=0.05, poll=0.01)


def test_wait_for_window_returns_when_present():
    client, _ = _client(FakeResp(payload={"results": [{"count": "1"}]}))
    client.wait_for_window("zeek", "1", "2", timeout=1.0, poll=0.01)


def test_wait_for_window_times_out_quietly():
    client, _ = _client(FakeResp(payload={"results": [{"count": "0"}]}))
    client.wait_for_window("zeek", "1", "2", timeout=0.05, poll=0.01)
