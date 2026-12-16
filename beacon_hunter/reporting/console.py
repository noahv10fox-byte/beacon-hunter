"""Console reporting with rich."""

from __future__ import annotations

from typing import List, Optional

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from beacon_hunter.detection.scoring import Finding
from beacon_hunter.mitre import techniques_for
from beacon_hunter.safe import clean

console = Console()


def print_findings(
    findings: List[Finding], min_score: int = 0, limit: Optional[int] = None
) -> None:
    """Print findings as a rich table (optionally limited to the top N by score)."""
    filtered = sorted(
        [f for f in findings if f.score >= min_score], key=lambda x: x.score, reverse=True
    )
    if limit is not None and limit >= 0:
        filtered = filtered[:limit]
    if not filtered:
        console.print("[green]No beacon findings above threshold.[/green]")
        return

    table = Table(title="Beacon Hunter Findings", show_lines=True)
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Src", style="white")
    table.add_column("Dst", style="white")
    table.add_column("Port", style="dim")
    table.add_column("Score", justify="right")
    table.add_column("Grade", justify="center")
    table.add_column("Samples", justify="right")
    table.add_column("Mean Interval", justify="right")
    table.add_column("CV", justify="right")
    table.add_column("Jitter", justify="right")
    table.add_column("Conf", justify="center")
    table.add_column("Top Signal", style="dim")

    for f in filtered:
        score_color = "red" if f.score >= 80 else "yellow" if f.score >= 60 else "green"
        top_signal = max(f.signals.signals, key=lambda s: s.score * s.weight, default=None)
        top_name = escape(top_signal.name) if top_signal else "-"
        table.add_row(
            escape(clean(f.finding_id)),
            escape(clean(f.src_ip)),
            escape(clean(f.dst)),
            str(f.dst_port or "-"),
            f"[{score_color}]{f.score:.1f}[/]",
            escape(clean(f.grade)),
            str(f.sample_count),
            f"{f.periodicity.mean_interval:.1f}s",
            f"{f.periodicity.cv:.3f}",
            f"{f.periodicity.jitter_ratio:.2f}",
            escape(clean(f.confidence)),
            top_name,
        )

    console.print(table)
    console.print(f"\n[bold]Total findings: {len(filtered)}[/bold] (threshold >= {min_score})")

    # Detailed breakdown for high-scoring findings
    for f in filtered:
        if f.score >= 70:
            console.print(
                f"\n[bold red]--- {escape(clean(f.finding_id))}: {escape(clean(f.src_ip))} -> {escape(clean(f.dst))} "
                f"(score {f.score:.1f}) ---[/bold red]"
            )
            console.print(f"  First seen: {f.first_seen.isoformat()}")
            console.print(f"  Last seen:  {f.last_seen.isoformat()}")
            grid = (
                f", grid={f.periodicity.interval_grid:.0f}s" if f.periodicity.interval_grid else ""
            )
            console.print(
                f"  Periodicity: CV={f.periodicity.cv:.4f}, mean_interval={f.periodicity.mean_interval:.1f}s, "
                f"range={f.periodicity.min_interval:.0f}-{f.periodicity.max_interval:.0f}s{grid}, "
                f"jitter_ratio={f.periodicity.jitter_ratio:.2f}, periodic={f.periodicity.is_periodic}, "
                f"jittered={f.periodicity.is_jittered}"
            )
            console.print(f"  Confidence: {escape(clean(f.confidence))}")
            techs = techniques_for(f)
            if techs:
                console.print(
                    "  ATT&CK: " + ", ".join(f"{t['id']} {escape(clean(t['name']))}" for t in techs)
                )
            for s in f.signals.signals:
                if s.score > 0:
                    console.print(
                        f"  [yellow]{escape(clean(s.name))}[/yellow] ({s.score:.0f} x {s.weight}): {escape(clean(s.evidence))}"
                    )
