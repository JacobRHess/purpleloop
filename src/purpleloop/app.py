"""Generate an installable Splunk app from the scenarios.

Each attack detection (expect: fires) is written as a scheduled saved search that alerts
when it returns results, and the app ships a coverage dashboard. This is the detections
deployed the way they would run in production Splunk, rather than only dispatched ad hoc
by the loop. Build it with `purpleloop build-app --out <dir>` and drop the result in
`$SPLUNK_HOME/etc/apps/`.
"""

from __future__ import annotations

from pathlib import Path

from purpleloop.models import Expect, Scenario

# The ATT&CK tactic each technique in the lab belongs to. A real deployment would pull this
# from the ATT&CK STIX data; the lab only uses a handful, so they are mapped directly. Used
# to annotate every generated alert with its technique and tactic.
_TACTIC: dict[str, str] = {
    "T1190": "Initial Access",
    "T1087.001": "Discovery",
    "T1053.003": "Persistence",
    "T1548.001": "Privilege Escalation",
    "T1070.002": "Defense Evasion",
    "T1021.004": "Lateral Movement",
    "T1560.001": "Collection",
    "T1071.004": "Command and Control",
    "T1048.003": "Exfiltration",
}

_APP_CONF = """\
[install]
is_configured = 0

[ui]
is_visible = 1
label = purpleloop

[launcher]
author = Jacob Hess
description = purpleloop lab detections as scheduled alerts, plus a coverage dashboard
version = 0.1.0
"""

_DEFAULT_META = """\
[]
access = read : [ * ], write : [ admin ]
export = system
"""

_DASHBOARD = """\
<dashboard version="1.1">
  <label>purpleloop coverage</label>
  <description>purpleloop lab detections and what they have caught recently.</description>
  <row>
    <panel>
      <title>Telemetry by index (last 24h)</title>
      <chart>
        <search>
          <query>| tstats count where index IN (host, zeek, suricata) by index</query>
          <earliest>-24h</earliest>
          <latest>now</latest>
        </search>
        <option name="charting.chart">pie</option>
      </chart>
    </panel>
    <panel>
      <title>Triggered detections (last 24h)</title>
      <table>
        <search>
          <query>index=_audit action=alert_fired ss_name="purpleloop - *"
| stats count by ss_name | rename ss_name as detection, count as fires</query>
          <earliest>-24h</earliest>
          <latest>now</latest>
        </search>
      </table>
    </panel>
  </row>
  <row>
    <panel>
      <title>Installed detection alerts</title>
      <table>
        <search>
          <query>| rest /services/saved/searches | search title="purpleloop - *"
| table title description cron_schedule | rename title as detection</query>
        </search>
      </table>
    </panel>
  </row>
</dashboard>
"""


def _enriched_search(search: str, attack: str) -> str:
    one_line = " ".join(search.split())
    tactic = _TACTIC.get(attack, "Unknown")
    return f'{one_line} | eval mitre_technique="{attack}", mitre_tactic="{tactic}"'


def _saved_search(name: str, search: str, description: str) -> str:
    return (
        f"[purpleloop - {name}]\n"
        f"search = {search}\n"
        f"description = {description}\n"
        "cron_schedule = */10 * * * *\n"
        "enableSched = 1\n"
        "dispatch.earliest_time = -15m\n"
        "dispatch.latest_time = now\n"
        "counttype = number of events\n"
        "relation = greater than\n"
        "quantity = 0\n"
        "alert.track = 1\n"
        "alert.severity = 4\n"
        "action.webhook = 0\n"
        "action.webhook.param.url = https://example.com/purpleloop\n"
    )


def render_savedsearches(scenarios: list[Scenario]) -> str:
    stanzas = [
        _saved_search(
            technique.detection.name,
            _enriched_search(
                technique.detection.search.read_text(encoding="utf-8"), technique.attack
            ),
            f"{scenario.title} ({technique.attack})",
        )
        for scenario in scenarios
        for technique in scenario.techniques
        if technique.detection.expect is Expect.FIRES
    ]
    return "\n".join(stanzas)


def build_app(scenarios: list[Scenario], out_dir: Path) -> Path:
    views = out_dir / "default" / "data" / "ui" / "views"
    views.mkdir(parents=True, exist_ok=True)
    (out_dir / "metadata").mkdir(parents=True, exist_ok=True)
    (out_dir / "default" / "app.conf").write_text(_APP_CONF, encoding="utf-8")
    (out_dir / "metadata" / "default.meta").write_text(_DEFAULT_META, encoding="utf-8")
    (out_dir / "default" / "savedsearches.conf").write_text(
        render_savedsearches(scenarios), encoding="utf-8"
    )
    (views / "purpleloop_coverage.xml").write_text(_DASHBOARD, encoding="utf-8")
    return out_dir
