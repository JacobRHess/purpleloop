"""Render a run's coverage as a self-contained HTML page and an ATT&CK Navigator layer.

Both are deterministic (no embedded timestamp) so a test can assert on them and CI can
diff them. A technique counts as covered when its detection fired as the scenario said
it should; a gap is a technique whose detection did not behave as declared.
"""

from __future__ import annotations

import html
import json
from typing import Any

from purpleloop.loop import RunResult, TechniqueResult

_CSS = """\
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--fg:#e6edf3;--muted:#8b949e;
--pass:#3fb950;--fail:#f85149;--accent:#58a6ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.wrap{max-width:920px;margin:0 auto;padding:32px 20px}
h1{font-size:20px;margin:0 0 4px}.sub{color:var(--muted);margin:0 0 24px}
.summary{display:flex;gap:24px;margin:0 0 24px;flex-wrap:wrap}
.summary div{background:var(--panel);border:1px solid var(--line);border-radius:8px;
padding:12px 18px}.summary b{font-size:22px;display:block}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600}
.pill{font-size:11px;font-weight:600;padding:2px 10px;border-radius:999px}
.pass{background:rgba(63,185,80,.15);color:var(--pass)}
.fail{background:rgba(248,81,73,.15);color:var(--fail)}
.eng{color:var(--muted);text-transform:uppercase;letter-spacing:.05em;font-size:11px}"""


def _row(result: TechniqueResult) -> str:
    cls, label = ("pass", "PASS") if result.passed else ("fail", "FAIL")
    fired = "fired" if result.fired else "silent"
    return (
        "<tr>"
        f"<td>{html.escape(result.attack)}</td>"
        f'<td class="eng">{html.escape(result.domain.value)}</td>'
        f"<td>{html.escape(result.detection)}</td>"
        f"<td>expect {html.escape(result.expect.value)}</td>"
        f"<td>{fired}</td>"
        f'<td><span class="pill {cls}">{label}</span></td>'
        "</tr>"
    )


def render_html(run: RunResult) -> str:
    passed = sum(1 for r in run.results if r.passed)
    fired = sum(1 for r in run.results if r.fired)
    rows = "\n".join(_row(r) for r in run.results)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>purpleloop coverage: {html.escape(run.scenario_id)}</title>
<style>{_CSS}</style>
</head>
<body>
<div class="wrap">
<h1>purpleloop coverage: {html.escape(run.scenario_id)}</h1>
<p class="sub">Mode {html.escape(run.mode)}. Each technique was emulated or replayed,
then its detection was run against the telemetry it produced.</p>
<div class="summary">
<div><b>{len(run.results)}</b>techniques</div>
<div><b style="color:var(--pass)">{passed}</b>as expected</div>
<div><b style="color:var(--fail)">{len(run.results) - passed}</b>gaps</div>
<div><b style="color:var(--accent)">{fired}</b>detections fired</div>
</div>
<table>
<tr><th>ATT&amp;CK</th><th>Domain</th><th>Detection</th><th>Expected</th><th>Result</th><th></th></tr>
{rows}
</table>
</div>
</body>
</html>
"""


def navigator_layer(run: RunResult) -> str:
    """An ATT&CK Navigator layer JSON, scored by coverage (100 covered, 0 gap)."""
    techniques: list[dict[str, Any]] = [
        {
            "techniqueID": r.attack,
            "score": 100 if r.passed else 0,
            "comment": f"{r.detection}: {'covered' if r.passed else 'gap'} ({r.domain.value})",
            "enabled": True,
        }
        for r in run.results
    ]
    layer: dict[str, Any] = {
        "name": f"purpleloop: {run.scenario_id}",
        "versions": {"layer": "4.5", "navigator": "4.9.1", "attack": "15"},
        "domain": "enterprise-attack",
        "description": f"purpleloop {run.mode}-mode coverage for scenario {run.scenario_id}",
        "techniques": techniques,
        "gradient": {"colors": ["#f85149", "#3fb950"], "minValue": 0, "maxValue": 100},
    }
    return json.dumps(layer, indent=2)
