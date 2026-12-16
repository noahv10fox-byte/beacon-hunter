"""JSON output for DNS beaconing findings.

DNS names, source addresses and evidence come straight from logs, so every
string is sanitized before serialization (see :mod:`beacon_hunter.safe`), and
numeric fields are coerced to finite values so a corrupt record cannot emit
``NaN``/``Infinity`` (which is not valid JSON and breaks consumers).
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from typing import Dict, List

from beacon_hunter import __version__
from beacon_hunter.detection.dns_beacon import DnsFinding
from beacon_hunter.mitre import dns_techniques
from beacon_hunter.safe import clean
from beacon_hunter.suppress import fingerprint_of

# json.dumps by default emits NaN/Infinity, which strict parsers reject.
_ALLOW_NAN = False


def _finite(value, default: float = 0.0) -> float:
    try:
        v = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return v if math.isfinite(v) else default


def _periodicity(p) -> Dict:
    return {
        "cv": round(_finite(p.cv, 1.0), 4),
        "mean_interval": round(_finite(p.mean_interval), 2),
        "std_interval": round(_finite(p.std_interval), 2),
        "jitter_ratio": round(_finite(p.jitter_ratio), 3),
        "min_interval": round(_finite(p.min_interval), 2),
        "max_interval": round(_finite(p.max_interval), 2),
        "interval_grid": getattr(p, "interval_grid", None),
        "is_periodic": bool(p.is_periodic),
        "is_jittered": bool(p.is_jittered),
    }


def dns_finding_to_dict(f: DnsFinding) -> Dict:
    signals = []
    for s in f.signals:
        if not isinstance(s, dict):
            continue
        signals.append(
            {
                "name": clean(s.get("name")),
                "score": _finite(s.get("score")),
                "evidence": clean(s.get("evidence")),
            }
        )
    return {
        "src_ip": clean(f.src_ip),
        "base_domain": clean(f.base_domain),
        "query_count": int(f.query_count),
        "unique_subdomains": int(f.unique_subdomains),
        "avg_subdomain_len": round(_finite(f.avg_subdomain_len), 1),
        "max_entropy": round(_finite(f.max_entropy), 2),
        "score": round(_finite(f.score), 1),
        "grade": clean(f.grade),
        "confidence": clean(f.confidence),
        "signals": signals,
        "periodicity": _periodicity(f.periodicity),
        "mitre": dns_techniques(f),
        "fingerprint": fingerprint_of(f),
    }


def dns_summary(findings: List[DnsFinding]) -> Dict:
    by_confidence = {"high": 0, "medium": 0, "low": 0}
    per_source: Dict[str, Dict] = {}
    per_domain: Dict[str, Dict] = {}
    for f in findings:
        by_confidence[f.confidence] = by_confidence.get(f.confidence, 0) + 1
        src = per_source.setdefault(
            f.src_ip, {"src_ip": clean(f.src_ip), "findings": 0, "max_score": 0.0}
        )
        src["findings"] += 1
        src["max_score"] = max(src["max_score"], _finite(f.score))
        dom = per_domain.setdefault(
            f.base_domain, {"base_domain": clean(f.base_domain), "findings": 0, "max_score": 0.0}
        )
        dom["findings"] += 1
        dom["max_score"] = max(dom["max_score"], _finite(f.score))
    top_sources = sorted(
        per_source.values(), key=lambda d: (d["max_score"], d["findings"]), reverse=True
    )[:20]
    top_domains = sorted(
        per_domain.values(), key=lambda d: (d["max_score"], d["findings"]), reverse=True
    )[:20]
    for d in top_sources + top_domains:
        d["max_score"] = round(d["max_score"], 1)
    return {"by_confidence": by_confidence, "top_sources": top_sources, "top_domains": top_domains}


def write_dns_json(findings: List[DnsFinding], path: str, min_score: int = 0) -> None:
    filtered = sorted(
        [f for f in findings if _finite(f.score) >= min_score],
        key=lambda f: _finite(f.score),
        reverse=True,
    )
    data = {
        "tool": "beacon-hunter",
        "version": __version__,
        "schema_version": "1.4",
        "mode": "dns",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(filtered),
        "min_score": min_score,
        "summary": dns_summary(filtered),
        "findings": [dns_finding_to_dict(f) for f in filtered],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, allow_nan=_ALLOW_NAN)
