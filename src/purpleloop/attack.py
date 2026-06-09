"""ATT&CK tactic metadata for the techniques the lab uses.

A real deployment would read this from the ATT&CK STIX bundle; the lab uses a handful, so
they are mapped directly. Shared by the Splunk app generator (to annotate alerts) and the
report (to draw kill-chain coverage).
"""

from __future__ import annotations

TACTIC: dict[str, str] = {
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

# Canonical kill-chain order, for showing coverage left to right.
TACTIC_ORDER: tuple[str, ...] = (
    "Initial Access",
    "Discovery",
    "Privilege Escalation",
    "Persistence",
    "Defense Evasion",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
)


def tactic_for(attack: str) -> str:
    return TACTIC.get(attack, "Unknown")
