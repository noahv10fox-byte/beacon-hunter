"""NDJSON (JSON Lines) output: one finding per line for log pipelines.

Every line is the same object the JSON report uses, so a SIEM can tail the file
or ship it through a shipper without re-parsing a wrapper document.
"""

from __future__ import annotations

import json
from typing import List

from beacon_hunter.detection.scoring import Finding


def write_ndjson(findings: List[Finding], path: str, min_score: int = 0) -> None:
    filtered = sorted(
        [f for f in findings if f.score >= min_score], key=lambda x: x.score, reverse=True
    )
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for finding in filtered:
            fh.write(json.dumps(finding.to_dict(), default=str) + "\n")
