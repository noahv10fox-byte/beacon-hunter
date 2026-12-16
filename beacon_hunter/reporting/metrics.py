"""Prometheus textfile metrics (node_exporter textfile collector).

Dashboards and alerts usually live next to the SIEM, not inside it. Writing a
small ``.prom`` file lets a scheduled Beacon Hunter run feed Grafana without any
network code in the tool itself.
"""

from __future__ import annotations

from typing import List

from beacon_hunter.detection.scoring import Finding

_HELP = {
    "beacon_hunter_findings": "Findings at or above the score threshold, by confidence.",
    "beacon_hunter_findings_total": "Total findings at or above the score threshold.",
    "beacon_hunter_suppressed_total": "Findings hidden by the acknowledgement file.",
    "beacon_hunter_top_score": "Highest finding score in this run (0 when none).",
    "beacon_hunter_mean_interval_seconds": "Mean interval of the top finding (0 when none).",
}


def _header(name: str) -> List[str]:
    return [f"# HELP {name} {_HELP[name]}", f"# TYPE {name} gauge"]


def write_prometheus(
    findings: List[Finding],
    path: str,
    min_score: int = 0,
    suppressed: int = 0,
) -> None:
    """Write Prometheus textfile metrics for one analysis run."""
    filtered = [f for f in findings if f.score >= min_score]
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in filtered:
        counts[f.confidence] = counts.get(f.confidence, 0) + 1
    top = max(filtered, key=lambda f: f.score, default=None)

    lines: List[str] = []
    lines += _header("beacon_hunter_findings")
    for confidence, count in counts.items():
        lines.append(f'beacon_hunter_findings{{confidence="{confidence}"}} {count}')
    lines += _header("beacon_hunter_findings_total")
    lines.append(f"beacon_hunter_findings_total {len(filtered)}")
    lines += _header("beacon_hunter_suppressed_total")
    lines.append(f"beacon_hunter_suppressed_total {int(suppressed)}")
    lines += _header("beacon_hunter_top_score")
    lines.append(f"beacon_hunter_top_score {top.score if top else 0.0:.1f}")
    lines += _header("beacon_hunter_mean_interval_seconds")
    lines.append(
        f"beacon_hunter_mean_interval_seconds {top.periodicity.mean_interval if top else 0.0:.2f}"
    )
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
