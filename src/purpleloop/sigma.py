"""Turn a detection's Sigma rule into the SPL the loop runs.

Detections are authored as Sigma rules so the logic is portable and standard; this converts
one to Splunk SPL with a pipeline that maps each lab logsource to its index and sourcetype.
Detections whose logic needs aggregation Sigma does not express (a byte-sum threshold, a
distinct-count fan-out) stay as native `.spl` files, and `detection_spl` reads those as-is.
"""

from __future__ import annotations

from pathlib import Path

from sigma.backends.splunk import SplunkBackend  # type: ignore[attr-defined]
from sigma.collection import SigmaCollection
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import AddConditionTransformation


def _pipeline() -> ProcessingPipeline:
    """Map each lab logsource to the Splunk index and sourcetype its telemetry lands in."""
    return ProcessingPipeline(
        name="purpleloop",
        items=[
            ProcessingItem(
                transformation=AddConditionTransformation(
                    {"index": "host", "sourcetype": "sysmon:linux"}
                ),
                rule_conditions=[LogsourceCondition(product="linux", category="process_creation")],
            ),
            ProcessingItem(
                transformation=AddConditionTransformation(
                    {"index": "zeek", "sourcetype": "zeek:json"}
                ),
                rule_conditions=[LogsourceCondition(product="zeek")],
            ),
            ProcessingItem(
                transformation=AddConditionTransformation(
                    {"index": "suricata", "sourcetype": "suricata:eve"}
                ),
                rule_conditions=[LogsourceCondition(product="suricata")],
            ),
        ],
    )


def sigma_to_spl(rule_text: str) -> str:
    queries = SplunkBackend(processing_pipeline=_pipeline()).convert(
        SigmaCollection.from_yaml(rule_text)
    )
    if not queries:  # pragma: no cover - a valid rule always yields a query; defensive only
        raise ValueError("Sigma rule produced no query")
    return str(queries[0])


def detection_spl(path: Path) -> str:
    """SPL for a detection: convert it if it is a Sigma rule, read it if it is raw SPL."""
    text = path.read_text(encoding="utf-8")
    if path.suffix in (".yml", ".yaml"):
        return sigma_to_spl(text)
    return text
