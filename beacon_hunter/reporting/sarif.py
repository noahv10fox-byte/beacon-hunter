"""SARIF 2.1.0 output for GitHub Code Scanning / SIEM ingestion."""

from __future__ import annotations

import hashlib
import json
from typing import List

from beacon_hunter import __version__
from beacon_hunter.detection.scoring import Finding
from beacon_hunter.mitre import techniques_for
from beacon_hunter.safe import clean

REPO_URL = "https://github.com/noahv10fox-byte/beacon-hunter"


def _level(score: float) -> str:
    if score >= 80:
        return "error"
    if score >= 60:
        return "warning"
    return "note"


def write_sarif(findings: List[Finding], path: str, min_score: int = 0) -> None:
    """Write findings to a SARIF 2.1.0 file."""
    filtered = [f for f in findings if f.score >= min_score]

    results = []
    for f in filtered:
        mitre = techniques_for(f)
        results.append(
            {
                "ruleId": "beacon-periodic-communication",
                "level": _level(f.score),
                "message": {
                    "text": (
                        f"Possible beaconing: {clean(f.src_ip)} -> {clean(f.dst)}:{f.dst_port or '*'} "
                        f"(score {f.score:.1f}, grade {clean(f.grade)}, confidence {clean(f.confidence)}, "
                        f"{f.sample_count} samples, CV={f.periodicity.cv:.4f}, "
                        f"mean_interval={f.periodicity.mean_interval:.1f}s)"
                    )
                },
                # Stable per-flow fingerprint so GitHub code scanning can track
                # the same finding across runs instead of reopening duplicates.
                "partialFingerprints": {
                    "beaconHunter/v1": hashlib.sha256(
                        f"{f.src_ip}|{f.dst}|{f.dst_port}|{f.proto}".encode("utf-8", "replace")
                    ).hexdigest()[:16]
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"telemetry/{f.src_ip}"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "score": round(f.score, 1),
                    "grade": clean(f.grade),
                    "confidence": clean(f.confidence),
                    "src_ip": clean(f.src_ip),
                    "dst": clean(f.dst),
                    "dst_port": f.dst_port,
                    "sample_count": f.sample_count,
                    "cv": round(f.periodicity.cv, 4),
                    "jitter_ratio": round(f.periodicity.jitter_ratio, 3),
                    "interval_grid": f.periodicity.interval_grid,
                    "is_periodic": f.periodicity.is_periodic,
                    "is_jittered": f.periodicity.is_jittered,
                    "mitre": mitre,
                    "tags": ["security", "beaconing"] + [t["id"] for t in mitre],
                },
            }
        )

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Beacon Hunter",
                        "version": __version__,
                        "informationUri": REPO_URL,
                        "rules": [
                            {
                                "id": "beacon-periodic-communication",
                                "name": "PeriodicCommunication",
                                "shortDescription": {
                                    "text": "Detects periodic beacon-like communication patterns."
                                },
                                "fullDescription": {
                                    "text": "Flags destination communications with suspiciously regular intervals "
                                    "(including jittered beacons), novel destinations, unusual ports, IOC matches, "
                                    "or anomalous volume patterns."
                                },
                                "defaultConfiguration": {"level": "warning"},
                                "helpUri": REPO_URL,
                                "properties": {"tags": ["security", "beaconing"]},
                            }
                        ],
                    }
                },
                "results": results,
            }
        ],
    }

    with open(path, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=2)
