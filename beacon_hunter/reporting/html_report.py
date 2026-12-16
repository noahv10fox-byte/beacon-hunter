"""HTML dashboard report for Beacon Hunter findings."""

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import List

from beacon_hunter.detection.scoring import Finding
from beacon_hunter.mitre import techniques_for
from beacon_hunter.safe import clean


def _esc(s) -> str:
    """Sanitize control characters then HTML-escape for safe rendering."""
    return html.escape(clean(s), quote=True)


def write_html(findings: List[Finding], path: str, min_score: int = 0) -> None:
    """Write an HTML dashboard of findings."""
    filtered = sorted(
        [f for f in findings if f.score >= min_score], key=lambda x: x.score, reverse=True
    )

    # Top destinations
    dst_counts: dict = {}
    for f in filtered:
        dst_counts[f.dst] = dst_counts.get(f.dst, 0) + f.sample_count
    top_dsts = sorted(dst_counts.items(), key=lambda x: x[1], reverse=True)[:10]

    # Timeline: bucket findings by hour
    timeline: dict = {}
    for f in filtered:
        hour = f.first_seen.strftime("%Y-%m-%d %H:00")
        timeline[hour] = timeline.get(hour, 0) + 1

    rows = []
    for f in filtered:
        sigs = "".join(
            f"<li><b>{_esc(s.name)}</b> ({s.score:.0f}×{s.weight}): {_esc(s.evidence)}</li>"
            for s in f.signals.signals
            if s.score > 0
        )
        mitre = ", ".join(t["id"] for t in techniques_for(f))
        rows.append(
            f"""<tr>
  <td>{_esc(f.finding_id)}</td>
  <td>{_esc(f.src_ip)}</td>
  <td>{_esc(f.dst)}</td>
  <td>{_esc(f.dst_port if f.dst_port is not None else "-")}</td>
  <td class="score">{_esc(f"{f.score:.1f}")}</td>
  <td>{_esc(f.grade)}</td>
  <td>{_esc(f.sample_count)}</td>
  <td>{_esc(f"{f.periodicity.mean_interval:.1f}s")}</td>
  <td>{_esc(f"{f.periodicity.cv:.4f}")}</td>
  <td>{_esc(f"{f.periodicity.jitter_ratio:.2f}")}</td>
  <td><ul>{sigs}</ul><div class="muted">ATT&amp;CK: {_esc(mitre)}</div></td>
</tr>"""
        )

    top_dst_html = "".join(f"<li>{_esc(d)} — {int(c)} events</li>" for d, c in top_dsts)
    timeline_html = "".join(
        f"<li>{_esc(h)}: {int(c)} finding(s)</li>" for h, c in sorted(timeline.items())
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="referrer" content="no-referrer">
<title>Beacon Hunter Dashboard</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; background: #0f172a; color: #e2e8f0; }}
  h1 {{ color: #38bdf8; }}
  h2 {{ color: #94a3b8; margin-top: 2rem; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 0.85rem; }}
  th, td {{ border: 1px solid #334155; padding: 0.5rem; vertical-align: top; }}
  th {{ background: #1e293b; color: #38bdf8; }}
  tr:nth-child(even) {{ background: #1e293b; }}
  .score {{ font-weight: bold; color: #f87171; }}
  ul {{ margin: 0; padding-left: 1.2rem; }}
  .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 2rem; }}
  .card {{ background: #1e293b; padding: 1rem; border-radius: 0.5rem; }}
  .muted {{ color: #64748b; font-size: 0.8rem; }}
</style>
</head>
<body>
<h1>🌧️ Beacon Hunter Dashboard</h1>
<p class="muted">Generated {datetime.now(timezone.utc).isoformat()} · {len(filtered)} finding(s) above threshold {int(min_score)}</p>

<div class="grid">
  <div class="card">
    <h2>Top destinations</h2>
    <ul>{top_dst_html or "<li>none</li>"}</ul>
  </div>
  <div class="card">
    <h2>Timeline (first seen)</h2>
    <ul>{timeline_html or "<li>none</li>"}</ul>
  </div>
</div>

<h2>Findings</h2>
<table>
<thead>
<tr>
  <th>ID</th><th>Src</th><th>Dst</th><th>Port</th><th>Score</th><th>Grade</th>
  <th>Samples</th><th>Mean Interval</th><th>CV</th><th>Jitter Ratio</th><th>Signals</th>
</tr>
</thead>
<tbody>
{"".join(rows) if rows else '<tr><td colspan="11">No findings</td></tr>'}
</tbody>
</table>

<p class="muted">Defensive detection only. Findings are hypotheses requiring investigation.</p>
</body>
</html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)
