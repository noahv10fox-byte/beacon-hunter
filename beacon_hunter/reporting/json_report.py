"""JSON report output."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import List

from beacon_hunter import __version__
from beacon_hunter.detection.scoring import Finding


def write_json(findings: List[Finding], path: str, min_score: int = 0) -> None:
    """Write findings to a JSON file."""
    filtered = [f for f in findings if f.score >= min_score]
    data = {
        "tool": "beacon-hunter",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(filtered),
        "min_score": min_score,
        "findings": [f.to_dict() for f in sorted(filtered, key=lambda x: x.score, reverse=True)],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, default=str)
