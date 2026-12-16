"""JSON report output."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Dict, List

from beacon_hunter import __version__
from beacon_hunter.detection.scoring import Finding
from beacon_hunter.safe import clean


def _summarize(filtered: List[Finding]) -> Dict:
    by_confidence = {"high": 0, "medium": 0, "low": 0}
    hosts: Dict[str, Dict] = {}
    for f in filtered:
        by_confidence[f.confidence] = by_confidence.get(f.confidence, 0) + 1
        h = hosts.setdefault(f.src_ip, {"src_ip": clean(f.src_ip), "findings": 0, "max_score": 0.0})
        h["findings"] += 1
        h["max_score"] = max(h["max_score"], f.score)
    top_hosts = sorted(hosts.values(), key=lambda h: (h["max_score"], h["findings"]), reverse=True)[
        :20
    ]
    for h in top_hosts:
        h["max_score"] = round(h["max_score"], 1)
    return {"by_confidence": by_confidence, "top_hosts": top_hosts}


def write_json(findings: List[Finding], path: str, min_score: int = 0, suppressed=None) -> None:
    """Write findings to a JSON file with a summary block."""
    filtered = sorted(
        [f for f in findings if f.score >= min_score], key=lambda x: x.score, reverse=True
    )
    suppressed_list = []
    for item in suppressed or []:
        if isinstance(item, tuple):
            finding, reason = item
        else:
            finding, reason = item, "allowlisted"
        d = finding.to_dict()
        d["suppressed"] = True
        d["suppressed_reason"] = reason
        suppressed_list.append(d)
    data = {
        "tool": "beacon-hunter",
        "version": __version__,
        "schema_version": "1.4",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(filtered),
        "min_score": min_score,
        "summary": _summarize(filtered),
        "findings": [f.to_dict() for f in filtered],
        "suppressed": suppressed_list,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, default=str)
