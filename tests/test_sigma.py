"""Sigma to SPL conversion. No Splunk."""

from __future__ import annotations

from purpleloop.sigma import detection_spl, sigma_to_spl

_RULE = """
title: t
id: 00000000-0000-4000-8000-000000000000
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    EventID: 1
    CommandLine|contains: '/etc/passwd'
  condition: selection
"""


def test_sigma_maps_logsource_to_index_and_sourcetype():
    spl = sigma_to_spl(_RULE)
    assert 'index="host"' in spl
    assert 'sourcetype="sysmon:linux"' in spl
    assert "/etc/passwd" in spl


def test_detection_spl_reads_raw_spl(tmp_path):
    path = tmp_path / "d.spl"
    path.write_text("index=host foo", encoding="utf-8")
    assert detection_spl(path) == "index=host foo"


def test_detection_spl_converts_a_sigma_rule(tmp_path):
    path = tmp_path / "d.yml"
    path.write_text(_RULE, encoding="utf-8")
    assert 'index="host"' in detection_spl(path)
