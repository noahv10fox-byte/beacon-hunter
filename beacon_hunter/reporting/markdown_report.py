"""Markdown report output (for PR comments, tickets, and docs)."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import List

from beacon_hunter import __version__
from beacon_hunter.detection.scoring import Finding
from beacon_hunter.mitre import techniques_for
from beacon_hunter.safe import clean

# Markdown/HTML structural characters that could break the document or inject
# links/images/HTML when they appear in attacker-controlled fields.
_MD_SPECIAL = re.compile(r"([\\`|\[\]*_])")
_ANGLE = re.compile(r"[<>]")


def _md(value) -> str:
    """Sanitize control chars and neutralize Markdown/HTML injection."""
    s = clean(value)
    s = s.replace("&", "&amp;")
    s = _ANGLE.sub(lambda m: "&lt;" if m.group(0) == "<" else "&gt;", s)
    s = _MD_SPECIAL.sub(r"\\\1", s)
    return s


def write_markdown(findings: List[Finding], path: str, min_score: int = 0) -> None:
    """Write findings to a Markdown report."""
    filtered = sorted(
        [f for f in findings if f.score >= min_score], key=lambda x: x.score, reverse=True
    )

    lines = [
        "# Beacon Hunter Report",
        "",
        f"Generated {datetime.now(timezone.utc).isoformat()} · "
        f"beacon-hunter v{__version__} · {len(filtered)} finding(s) ≥ {int(min_score)}",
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
                f"| {_md(f.finding_id)} | {_md(f.src_ip)} | {_md(f.dst)} | {f.dst_port if f.dst_port is not None else '-'} | "
                f"{f.score:.1f} | {_md(f.grade)} | {_md(f.confidence)} | {int(f.sample_count)} | "
                f"{f.periodicity.mean_interval:.1f}s | {f.periodicity.cv:.3f} | {f.periodicity.jitter_ratio:.2f} |"
            )
        lines.append("")
        for f in filtered:
            fired = [s for s in f.signals.signals if s.score > 0]
            if not fired:
                continue
            lines.append(
                f"### {_md(f.finding_id)}: `{_md(f.src_ip)}` → `{_md(f.dst)}:{f.dst_port or '*'}`"
            )
            lines.append("")
            techniques = techniques_for(f)
            if techniques:
                lines.append(
                    "ATT&CK: " + ", ".join(f"`{t['id']}` {_md(t['name'])}" for t in techniques)
                )
                lines.append("")
            for s in fired:
                lines.append(f"- **{_md(s.name)}** ({s.score:.0f}×{s.weight}): {_md(s.evidence)}")
            lines.append("")

    lines += [
        "",
        "> Defensive detection only. Findings are hypotheses requiring investigation.",
        "",
    ]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
