# Changelog

Notable changes to purpleloop. Format follows [Keep a Changelog](https://keepachangelog.com/).

## [0.1.0] — unreleased

### Added
- Closed-loop purple-team detection lab: emulate an ATT&CK technique, capture the telemetry
  it produces, ship it to Splunk, replay the detections, and report coverage.
- 10 scenarios across initial access, discovery, persistence, privilege escalation, defense
  evasion, lateral movement, collection, C2, and exfiltration, plus a benign baseline
  (false-positive test), on host (Sysmon-for-Linux), network (Zeek), and IDS (Suricata)
  telemetry.
- Fixture mode replays committed telemetry; the CI `validate` job boots Splunk in Docker
  and asserts every detection behaves as declared on every push.
- Live mode (`purpleloop run --mode live`): runs the real Atomic Red Team test in the
  victim and detects on the telemetry it produces (Sysmon-for-Linux → `purpleloop forward`
  → Splunk). Proven end to end on a real lab.
- Combined coverage report, ATT&CK Navigator layer, and a kill-chain coverage view.
- Deployable Splunk app generated from the scenarios (`purpleloop build-app`): each
  detection as a scheduled, ATT&CK-annotated saved-search alert, plus a coverage dashboard.
- Hardening: ruff, mypy (strict), bandit, pip-audit, a branch-coverage gate, a zizmor
  workflow audit, a gitleaks secret scan, SHA-pinned actions, Dependabot, and SECURITY.md.
