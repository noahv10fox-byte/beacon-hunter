"""CSV report output for spreadsheet/SOC ingestion.

Cells are sanitized and protected against CSV/spreadsheet formula injection
(CWE-1236): a value starting with =, +, -, @ or a tab/CR is prefixed with a
single quote so spreadsheet apps treat it as text.
"""

from __future__ import annotations

import csv
from typing import List

from beacon_hunter.detection.scoring import Finding
from beacon_hunter.mitre import format_ids, techniques_for
from beacon_hunter.safe import clean

_HEADERS = [
    "finding_id",
    "src_ip",
    "dst",
    "dst_port",
    "proto",
    "score",
    "grade",
    "confidence",
    "mitre",
    "sample_count",
    "mean_interval_s",
    "cv",
    "jitter_ratio",
    "is_periodic",
    "is_jittered",
    "first_seen",
    "last_seen",
]

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _cell(value) -> str:
    s = clean(value)
    if s and s[0] in _FORMULA_PREFIXES:
        s = "'" + s
    return s


def write_csv(findings: List[Finding], path: str, min_score: int = 0) -> None:
    """Write findings to a CSV file (RFC 4180, formula-injection safe)."""
    filtered = sorted(
        [f for f in findings if f.score >= min_score], key=lambda x: x.score, reverse=True
    )
    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(_HEADERS)
        for f in filtered:
            writer.writerow(
                [
                    _cell(f.finding_id),
                    _cell(f.src_ip),
                    _cell(f.dst),
                    _cell(f.dst_port if f.dst_port is not None else ""),
                    _cell(f.proto),
                    f"{f.score:.1f}",
                    _cell(f.grade),
                    _cell(f.confidence),
                    _cell(format_ids(techniques_for(f))),
                    int(f.sample_count),
                    f"{f.periodicity.mean_interval:.2f}",
                    f"{f.periodicity.cv:.4f}",
                    f"{f.periodicity.jitter_ratio:.3f}",
                    str(f.periodicity.is_periodic),
                    str(f.periodicity.is_jittered),
                    f.first_seen.isoformat(),
                    f.last_seen.isoformat(),
                ]
            )
