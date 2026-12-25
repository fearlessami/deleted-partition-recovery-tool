from __future__ import annotations

import html
import json
from pathlib import Path

from partition_recovery_tool.models import AnalysisResult, PartitionRecord, TableInfo


def write_json_report(analysis: AnalysisResult, output_path: str) -> None:
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    Path(output_path).write_text(json.dumps(analysis.to_dict(), indent=2), encoding="utf-8")


def write_html_report(analysis: AnalysisResult, output_path: str) -> None:
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    Path(output_path).write_text(_render_html(analysis), encoding="utf-8")


def _render_html(analysis: AnalysisResult) -> str:
    sections = [
        _summary_card(analysis),
        _hex_section(analysis.hex_preview),
        _table_section("Detected Active Table", analysis.primary_table, analysis.sector_size),
        _table_section("Backup GPT", analysis.backup_gpt, analysis.sector_size),
        _candidate_section(analysis.scan_candidates, analysis.sector_size),
        _table_section("Suggested Recovery", analysis.recovered_table, analysis.sector_size),
        _list_section("Findings", analysis.findings),
        _list_section("Recommendations", analysis.recommendations),
    ]
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Partition Recovery Report</title>
  <style>
    :root {{
      --bg: #f3efe7;
      --panel: #fffdf8;
      --ink: #14213d;
      --accent: #a44a3f;
      --muted: #6b7280;
      --line: #d8cfbf;
      --ok: #1f7a42;
      --warn: #9a6a00;
    }}
    body {{
      background: linear-gradient(135deg, #f7f4ee 0%, #ebe1d1 100%);
      color: var(--ink);
      font-family: Georgia, "Times New Roman", serif;
      margin: 0;
      padding: 2rem;
    }}
    main {{
      max-width: 1100px;
      margin: 0 auto;
    }}
    h1, h2 {{
      margin-bottom: 0.4rem;
    }}
    .lede {{
      color: var(--muted);
      margin-top: 0;
    }}
    .card {{
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 14px;
      padding: 1.2rem 1.4rem;
      margin: 1rem 0;
      box-shadow: 0 10px 30px rgba(20, 33, 61, 0.06);
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.95rem;
    }}
    th, td {{
      border-bottom: 1px solid var(--line);
      padding: 0.65rem;
      text-align: left;
      vertical-align: top;
    }}
    th {{
      color: var(--accent);
    }}
    .tag {{
      display: inline-block;
      padding: 0.2rem 0.55rem;
      border-radius: 999px;
      background: #efe5d6;
      margin-right: 0.3rem;
    }}
    .ok {{ color: var(--ok); }}
    .warn {{ color: var(--warn); }}
    ul {{ margin-top: 0.4rem; }}
    pre {{
      margin: 0;
      padding: 0.8rem;
      border: 1px solid var(--line);
      border-radius: 10px;
      background: #faf6ef;
      white-space: pre-wrap;
      overflow-x: auto;
      font-family: Consolas, "Courier New", monospace;
      font-size: 0.85rem;
    }}
  </style>
</head>
<body>
  <main>
    <h1>Deleted/Corrupted Partition Table Recovery Report</h1>
    <p class="lede">Generated from forensic image analysis. Preserve the original evidence and perform repairs only on a verified working copy.</p>
    {''.join(sections)}
  </main>
</body>
</html>
"""


def _summary_card(analysis: AnalysisResult) -> str:
    primary = analysis.primary_table.scheme if analysis.primary_table else "Unknown"
    recovered = analysis.recovered_table.scheme if analysis.recovered_table else "None"
    case_info = "".join(
        f"<li><strong>{html.escape(str(key))}</strong>: {html.escape(str(value))}</li>"
        for key, value in analysis.case_info.items()
    ) or "<li>None</li>"
    return f"""
<section class="card">
  <h2>Case Summary</h2>
  <p><span class="tag">Image</span> {html.escape(analysis.image_path)}</p>
  <p><span class="tag">Input Type</span> {html.escape(analysis.input_type)}</p>
  <p><span class="tag">Size</span> {analysis.image_size_bytes:,} bytes</p>
  <p><span class="tag">Sector Size</span> {analysis.sector_size} bytes</p>
  <p><span class="tag">Partition Status</span> {html.escape(analysis.partition_status)}</p>
  <p><span class="tag">Confidence Score</span> {analysis.confidence_score}</p>
  <p><span class="tag">Recovery Method</span> {html.escape(analysis.recovery_method)}</p>
  <p><span class="tag">Detected Scheme</span> {html.escape(primary)}</p>
  <p><span class="tag">Recovery Proposal</span> {html.escape(recovered)}</p>
  <h3>Case Info</h3>
  <ul>{case_info}</ul>
</section>
"""


def _hex_section(hex_preview: dict[str, str]) -> str:
    if not hex_preview:
        return """
<section class="card">
  <h2>Hex Preview</h2>
  <p>No hex preview data available.</p>
</section>
"""
    blocks = []
    for name, dump in hex_preview.items():
        blocks.append(f"<h3>{html.escape(name)}</h3><pre>{html.escape(dump)}</pre>")
    return f"""
<section class="card">
  <h2>Hex Preview</h2>
  {''.join(blocks)}
</section>
"""


def _table_section(title: str, table: TableInfo | None, sector_size: int) -> str:
    if table is None:
        return f"""
<section class="card">
  <h2>{html.escape(title)}</h2>
  <p>No data available.</p>
</section>
"""
    rows = "".join(_partition_row(partition, sector_size) for partition in table.partitions) or (
        "<tr><td colspan='8'>No partitions recorded.</td></tr>"
    )
    warnings = "".join(f"<li>{html.escape(item)}</li>" for item in table.warnings) or "<li>None</li>"
    return f"""
<section class="card">
  <h2>{html.escape(title)}</h2>
  <p>{html.escape(table.description)}</p>
  <p>Status: <strong class="{'ok' if table.is_valid else 'warn'}">{'Valid' if table.is_valid else 'Needs attention'}</strong></p>
  <table>
    <thead>
      <tr>
        <th>#</th>
        <th>Start LBA</th>
        <th>End LBA</th>
        <th>Size (LBA)</th>
        <th>Type</th>
        <th>Filesystem</th>
        <th>Source</th>
        <th>Notes</th>
      </tr>
    </thead>
    <tbody>{rows}</tbody>
  </table>
  <h3>Warnings</h3>
  <ul>{warnings}</ul>
</section>
"""


def _candidate_section(candidates: list[PartitionRecord], sector_size: int) -> str:
    if not candidates:
        return """
<section class="card">
  <h2>Signature Scan Candidates</h2>
  <p>No candidate partitions were identified.</p>
</section>
"""
    rows = "".join(_partition_row(candidate, sector_size) for candidate in candidates)
    return f"""
<section class="card">
  <h2>Signature Scan Candidates</h2>
  <table>
    <thead>
      <tr>
        <th>#</th>
        <th>Start LBA</th>
        <th>End LBA</th>
        <th>Size (LBA)</th>
        <th>Type</th>
        <th>Filesystem</th>
        <th>Source</th>
        <th>Notes</th>
      </tr>
    </thead>
    <tbody>{rows}</tbody>
  </table>
</section>
"""


def _partition_row(partition: PartitionRecord, sector_size: int) -> str:
    notes = "<br>".join(html.escape(note) for note in partition.notes) if partition.notes else ""
    return f"""
<tr>
  <td>{html.escape(str(partition.index or '-'))}</td>
  <td>{partition.start_lba}</td>
  <td>{partition.end_lba}</td>
  <td>{partition.size_lba}</td>
  <td>{html.escape(partition.partition_type)}</td>
  <td>{html.escape(partition.filesystem)}</td>
  <td>{html.escape(partition.source)}</td>
  <td>{notes}</td>
</tr>
"""


def _list_section(title: str, values: list[str]) -> str:
    items = "".join(f"<li>{html.escape(value)}</li>" for value in values) or "<li>None</li>"
    return f"""
<section class="card">
  <h2>{html.escape(title)}</h2>
  <ul>{items}</ul>
</section>
"""
