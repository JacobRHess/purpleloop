"""Minimal Splunk client for the lab: HEC event posting and REST search, no SDK.

Adapted from the splunk-bots-hunts harness. It targets the local lab Splunk, whose
certificate is self-signed, so TLS verification is off by default and is turned on with
PL_SPLUNK_VERIFY=true for a trusted endpoint. Every call maps a transport failure to a
SplunkError so the loop can report it cleanly rather than leaking a requests exception.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Any

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_DEV_HEC_TOKEN = "00000000-0000-0000-0000-000000000000"  # noqa: S105  # nosec B105


class SplunkError(RuntimeError):
    """Splunk was unreachable or returned something we cannot use."""


@dataclass(frozen=True, slots=True)
class SplunkConfig:
    # Host and ports default from the environment so the lab can run on alternate ports
    # (e.g. when a native Splunk already owns 8088/8089), matching the compose mapping.
    host: str = field(default_factory=lambda: os.environ.get("PL_SPLUNK_HOST", "localhost"))
    hec_port: int = field(default_factory=lambda: int(os.environ.get("PL_HEC_PORT", "8088")))
    api_port: int = field(default_factory=lambda: int(os.environ.get("PL_API_PORT", "8089")))
    username: str = "admin"
    password: str = "changeme"  # noqa: S105 - lab default, see --splunk-password
    hec_token: str = _DEV_HEC_TOKEN
    timeout: int = 60
    # TLS verification is off by default because the lab Splunk uses a self-signed cert on
    # localhost. Point at a real Splunk by setting PL_SPLUNK_VERIFY=true (verify with the
    # system trust store) once it has a trusted certificate.
    verify: bool = field(
        default_factory=lambda: (
            os.environ.get("PL_SPLUNK_VERIFY", "").lower() in ("1", "true", "yes")
        )
    )


class SplunkClient:
    def __init__(self, config: SplunkConfig | None = None) -> None:
        self.config = config or SplunkConfig()
        self._session = requests.Session()
        self._session.verify = self.config.verify

    def _api(self, path: str) -> str:
        return f"https://{self.config.host}:{self.config.api_port}{path}"

    def wait_ready(self, attempts: int = 40, delay: float = 5.0) -> None:
        """Poll the management port until Splunk answers, or give up."""
        for _ in range(attempts):
            try:
                resp = self._session.get(
                    self._api("/services/server/info"),
                    auth=(self.config.username, self.config.password),
                    params={"output_mode": "json"},
                    timeout=self.config.timeout,
                )
                if resp.status_code == 200:
                    return
            except requests.RequestException:
                pass
            time.sleep(delay)
        raise SplunkError(f"Splunk not ready after {attempts} attempts")

    def post_events(self, events: list[dict[str, Any]], index: str) -> int:
        """Send events to HEC, one envelope per event, into the named index."""
        url = f"https://{self.config.host}:{self.config.hec_port}/services/collector/event"
        lines: list[str] = []
        for event in events:
            envelope: dict[str, Any] = {
                "event": event,
                "index": index,
                "sourcetype": event.get("sourcetype", "_json"),
            }
            if "_time" in event:
                envelope["time"] = event["_time"]
            lines.append(json.dumps(envelope))
        try:
            resp = self._session.post(
                url,
                headers={"Authorization": f"Splunk {self.config.hec_token}"},
                data="\n".join(lines),
                timeout=self.config.timeout,
            )
        except requests.RequestException as exc:
            raise SplunkError(f"HEC post failed: {exc}") from exc
        if resp.status_code != 200:
            raise SplunkError(f"HEC returned {resp.status_code}: {resp.text[:200]}")
        return len(events)

    def search(self, spl: str, earliest: str = "-10y", latest: str = "now") -> list[dict[str, Any]]:
        """Run an SPL search to completion (oneshot) and return the result rows."""
        query = spl.strip()
        if not query.startswith("|") and not query.lower().startswith("search"):
            query = f"search {query}"
        try:
            resp = self._session.post(
                self._api("/services/search/jobs"),
                auth=(self.config.username, self.config.password),
                data={
                    "search": query,
                    "earliest_time": earliest,
                    "latest_time": latest,
                    "exec_mode": "oneshot",
                    "output_mode": "json",
                    "count": 0,
                },
                timeout=self.config.timeout,
            )
        except requests.RequestException as exc:
            raise SplunkError(f"search failed: {exc}") from exc
        if resp.status_code != 200:
            raise SplunkError(f"search returned {resp.status_code}: {resp.text[:200]}")
        try:
            payload = resp.json()
        except ValueError as exc:
            raise SplunkError(f"search results were not JSON: {exc}") from exc
        rows = payload.get("results", []) if isinstance(payload, dict) else []
        return [row for row in rows if isinstance(row, dict)]

    def count(self, index: str, earliest: str = "-10y", latest: str = "now") -> int:
        # Use a raw search, not tstats: tstats reads the tsidx, which can report events
        # before a raw search (and therefore a detection) can actually return them. The
        # readiness check has to see what the detection will see.
        rows = self.search(f"search index={index} | stats count", earliest, latest)
        if not rows:
            return 0
        try:
            return int(rows[0].get("count", 0))
        except (ValueError, TypeError):
            return 0

    def wait_for_count(
        self, index: str, expected: int, timeout: float = 180.0, poll: float = 3.0
    ) -> None:
        """Wait until at least `expected` events are searchable in `index`.

        HEC accepts events before they are indexed, so the loop calls this after
        ingesting a fixture to avoid evaluating a detection against an index that
        has not caught up yet. It returns quietly on timeout; the detection then
        runs against whatever is there, which a missing-data result will reveal.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.count(index) >= expected:
                return
            time.sleep(poll)

    def wait_for_window(
        self, index: str, earliest: str, latest: str, timeout: float = 30.0, poll: float = 2.0
    ) -> None:
        """Wait until any event lands in `index` within [earliest, latest].

        The barrier a live run uses after emulation: the sensors stream into Splunk
        during the attack, and this confirms the window's telemetry is searchable before
        the detection runs, instead of guessing with a fixed sleep. Returns quietly on
        timeout, like wait_for_count.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.count(index, earliest, latest) >= 1:
                return
            time.sleep(poll)
