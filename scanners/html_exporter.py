from __future__ import annotations

import html
from typing import Any, Dict


def _e(v: Any) -> str:
    return html.escape("" if v is None else str(v))


def render_standalone_html_report(report: Dict[str, Any]) -> str:
    """Generate a self-contained, printable, 100% offline HTML report."""
    fi = report.get("file_info", {})
    verdict = report.get("verdict", "UNKNOWN")
    score = report.get("risk_score", 0)
    v_color = "#dc2626" if verdict == "MALICIOUS" else ("#ea580c" if verdict == "SUSPICIOUS" else ("#ca8a04" if verdict.startswith("LOW") else "#16a34a"))

    findings_html = []
    for f in report.get("findings", []):
        sev = f.get("severity", "INFO")
        if sev == "PASS":
            continue
        src_badge = f'<span class="src-badge">{_e(f["source_path"])}</span>' if f.get("source_path") else ""
        ev_rows = []
        for ev in f.get("evidence", []):
            loc = []
            if ev.get("offset_hex"):
                loc.append(f"Offset {ev['offset_hex']}")
            if ev.get("line"):
                loc.append(f"Line {ev['line']}")
            loc_str = f" ({', '.join(loc)})" if loc else ""
            hex_block = f'<pre class="hex">{_e(ev["hex_context"])}</pre>' if ev.get("hex_context") else ""
            code_block = ""
            if ev.get("code_context"):
                c_lines = []
                for row in ev["code_context"]:
                    marker = ">>" if row.get("is_match") else "  "
                    c_lines.append(f"{marker}{row.get('line', ''):>4} | {row.get('text', '')}")
                code_block = f'<pre class="hex">{_e(chr(10).join(c_lines))}</pre>'
            ev_rows.append(
                f'<div class="ev"><strong>{_e(ev.get("label"))}{_e(loc_str)}:</strong> '
                f'<code>{_e(ev.get("value"))}</code>{code_block}{hex_block}</div>'
            )
        rec = f'<div class="rec"><strong>Recommendation:</strong> {_e(f["recommendation"])}</div>' if f.get("recommendation") else ""
        findings_html.append(
            f"""
            <div class="finding sev-{_e(sev)}">
              <div class="f-head">
                <span class="pill p-{_e(sev)}">{_e(sev)}</span>
                <strong>{_e(f.get("title"))}</strong> {src_badge}
                <span class="pts">{'+' + str(f.get('score_impact')) + ' pts' if f.get('score_impact') else ''}</span>
              </div>
              <div class="f-meta">Engine: {_e(f.get("engine"))} | Category: {_e(f.get("category"))} | ID: {_e(f.get("check_id"))}</div>
              <p>{_e(f.get("description"))}</p>
              {''.join(ev_rows)}
              {rec}
            </div>
            """
        )

    if not findings_html:
        findings_html.append('<div class="clean-box">All offline security checks passed with zero alerts.</div>')

    tree_rows = []
    for node in report.get("archive_tree", []):
        tree_rows.append(
            f"<tr><td class='mono'>{_e(node.get('path'))}</td><td>{_e(node.get('true_type'))}</td>"
            f"<td>{_e(node.get('verdict'))}</td><td class='mono'>{node.get('risk_score', 0)}/100</td>"
            f"<td>{node.get('alert_count', 0)}</td></tr>"
        )
    tree_section = ""
    if tree_rows:
        tree_section = f"""
        <h2>Recursive Archive Tree ({len(tree_rows)} inner files scanned in memory)</h2>
        <table>
          <thead><tr><th>Inner Path</th><th>Type</th><th>Verdict</th><th>Score</th><th>Alerts</th></tr></thead>
          <tbody>{''.join(tree_rows)}</tbody>
        </table>
        """

    eng_rows = []
    for e in report.get("engines", []):
        eng_rows.append(
            f"<tr><td><strong>{_e(e.get('engine'))}</strong></td><td>{_e(e.get('status'))}</td>"
            f"<td class='mono'>{e.get('duration_ms')} ms</td><td>{_e(e.get('summary'))}</td></tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>OpenScan Glass-Box Report — {_e(fi.get('filename', 'file'))}</title>
<style>
  body {{ font-family: "Segoe UI", Arial, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 28px; }}
  .wrap {{ max-width: 1050px; margin: 0 auto; background: #fff; border: 1px solid #cbd5e1; border-radius: 12px; padding: 28px 32px; }}
  .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #e2e8f0; padding-bottom: 16px; margin-bottom: 20px; }}
  .verdict {{ background: {v_color}; color: #fff; padding: 8px 18px; border-radius: 999px; font-weight: 800; font-size: 16px; }}
  h1 {{ margin: 0; font-size: 22px; }}
  h2 {{ font-size: 16px; margin-top: 26px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }}
  .meta-grid {{ display: grid; grid-template-columns: 140px 1fr; gap: 6px 14px; font-size: 13px; background: #f1f5f9; padding: 14px; border-radius: 8px; }}
  .mono, code, pre {{ font-family: Consolas, "Courier New", monospace; }}
  .finding {{ border: 1px solid #cbd5e1; border-left: 5px solid #64748b; border-radius: 8px; padding: 14px; margin-bottom: 12px; page-break-inside: avoid; }}
  .sev-CRITICAL {{ border-left-color: #dc2626; background: #fef2f2; }}
  .sev-HIGH {{ border-left-color: #ea580c; background: #fff7ed; }}
  .sev-MEDIUM {{ border-left-color: #ca8a04; background: #fefce8; }}
  .sev-LOW {{ border-left-color: #0284c7; background: #f0f9ff; }}
  .f-head {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .f-meta {{ font-size: 11.5px; color: #475569; margin: 4px 0 8px; }}
  .pill {{ font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 5px; color: #fff; }}
  .p-CRITICAL {{ background: #dc2626; }} .p-HIGH {{ background: #ea580c; }} .p-MEDIUM {{ background: #ca8a04; }}
  .p-LOW {{ background: #0284c7; }} .p-INFO {{ background: #6366f1; }}
  .src-badge {{ background: #e2e8f0; color: #1e293b; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-family: Consolas, monospace; }}
  .pts {{ margin-left: auto; font-weight: 700; color: #dc2626; font-size: 12px; }}
  .ev {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 6px; padding: 8px 10px; margin-top: 6px; font-size: 12px; word-break: break-all; }}
  .hex {{ background: #0f172a; color: #93c5fd; padding: 8px; border-radius: 6px; overflow-x: auto; font-size: 11px; margin-top: 6px; }}
  .rec {{ margin-top: 8px; font-size: 12.5px; color: #0369a1; }}
  .clean-box {{ background: #f0fdf4; border: 1px solid #86efac; color: #166534; padding: 16px; border-radius: 8px; font-weight: 600; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; margin-top: 8px; }}
  th, td {{ border-bottom: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; }}
  th {{ background: #f8fafc; color: #475569; }}
  .print-btn {{ background: #0f172a; color: #fff; border: none; padding: 8px 16px; border-radius: 6px; cursor: pointer; font-weight: 600; }}
  @media print {{ .print-btn {{ display: none; }} body {{ background: #fff; padding: 0; }} .wrap {{ border: none; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <h1>OpenScan Glass-Box — Offline Forensic Report</h1>
      <div style="font-size:12.5px; color:#475569;">Scan ID: {_e(report.get('scan_id'))} • {_e(report.get('timestamp'))} • Duration: {report.get('total_duration_ms')} ms</div>
    </div>
    <div style="display:flex; align-items:center; gap:12px;">
      <button class="print-btn" onclick="window.print()">Print / Save PDF</button>
      <span class="verdict">{_e(verdict)} ({score}/100)</span>
    </div>
  </div>

  <div class="meta-grid">
    <strong>Filename:</strong><span class="mono">{_e(fi.get('filename'))}</span>
    <strong>True Type:</strong><span>{_e(fi.get('true_description', fi.get('true_type')))}</span>
    <strong>Size:</strong><span class="mono">{fi.get('size_bytes', 0):,} bytes</span>
    <strong>Entropy:</strong><span class="mono">{report.get('entropy', {}).get('overall', 0):.4f} / 8.0000</span>
    <strong>MD5:</strong><span class="mono">{_e(fi.get('md5'))}</span>
    <strong>SHA1:</strong><span class="mono">{_e(fi.get('sha1'))}</span>
    <strong>SHA256:</strong><span class="mono">{_e(fi.get('sha256'))}</span>
  </div>

  <h2>Detailed Findings &amp; Evidence</h2>
  {''.join(findings_html)}

  {tree_section}

  <h2>Offline Engines Summary</h2>
  <table>
    <thead><tr><th>Engine</th><th>Status</th><th>Duration</th><th>Summary</th></tr></thead>
    <tbody>{''.join(eng_rows)}</tbody>
  </table>
</div>
</body>
</html>
"""
