"""Markdown report output (for PR comments, tickets, and docs)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List

from beacon_hunter import __version__
from beacon_hunter.detection.scoring import Finding


def _esc(s) -> str:
    return str(s).replace("|", "\\|")


def write_markdown(findings: List[Finding], path: str, min_score: int = 0) -> None:
    """Write findings to a Markdown report."""
    filtered = sorted([f for f in findings if f.score >= min_score], key=lambda x: x.score, reverse=True)

    lines = [
        "# Beacon Hunter Report",
        "",
        f"Generated {datetime.now(timezone.utc).isoformat()} · "
        f"beacon-hunter v{__version__} · {len(filtered)} finding(s) ≥ {min_score}",
        "",
    ]

    if not filtered:
        lines.append("_No findings above threshold._")
    else:
        lines += [
            "| ID | Src | Dst | Port | Score | Grade | Conf | Samples | Interval | CV | Jitter |",
            "|----|-----|-----|------|-------|-------|------|---------|----------|----|--------|",
        ]
        for f in filtered:
            lines.append(
                f"| {_esc(f.finding_id)} | {_esc(f.src_ip)} | {_esc(f.dst)} | {f.dst_port or '-'} | "
                f"{f.score:.1f} | {f.grade} | {f.confidence} | {f.sample_count} | "
                f"{f.periodicity.mean_interval:.1f}s | {f.periodicity.cv:.3f} | {f.periodicity.jitter_ratio:.2f} |"
            )
        lines.append("")
        for f in filtered:
            fired = [s for s in f.signals.signals if s.score > 0]
            if not fired:
                continue
            lines.append(f"### {f.finding_id}: `{f.src_ip}` → `{f.dst}:{f.dst_port or '*'}`")
            lines.append("")
            for s in fired:
                lines.append(f"- **{s.name}** ({s.score:.0f}×{s.weight}): {s.evidence}")
            lines.append("")

    lines += [
        "",
        "> Defensive detection only. Findings are hypotheses requiring investigation.",
        "",
    ]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
