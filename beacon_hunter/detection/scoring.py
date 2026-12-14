"""Scoring and finding generation for Beacon Hunter."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import PeriodicityResult
from beacon_hunter.detection.signals import Signal, SignalSet
from beacon_hunter.ingest.base import Event, parse_ts
from beacon_hunter.mitre import techniques_for
from beacon_hunter.safe import clean
from beacon_hunter.suppress import fingerprint_of


def _safe_int(value, default=0):
    try:
        if value is None:
            return default
        if isinstance(value, bool):
            return int(value)
        return int(float(value))
    except (TypeError, ValueError, OverflowError):
        return default


def _port_or_none(value):
    if value is None:
        return None
    s = str(value).strip()
    if s == "":
        return None
    try:
        v = int(float(s))
    except (TypeError, ValueError, OverflowError):
        return None
    if v < 0 or v > 65535:
        return None
    return v


def _safe_float(value, default=0.0):
    try:
        if value is None:
            return default
        if isinstance(value, bool):
            return float(int(value))
        v = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return v if math.isfinite(v) else default


@dataclass
class Finding:
    """A beacon detection finding."""

    finding_id: str
    src_ip: str
    dst: str
    dst_port: Optional[int]
    proto: str
    score: float  # 0-100
    grade: str
    confidence: str
    sample_count: int
    first_seen: datetime
    last_seen: datetime
    periodicity: PeriodicityResult
    signals: SignalSet
    events: List[Event] = field(default_factory=list, repr=False)

    @property
    def is_actionable(self) -> bool:
        return self.score >= 60.0

    def to_dict(self) -> Dict:
        return {
            "finding_id": clean(self.finding_id),
            "src_ip": clean(self.src_ip),
            "dst": clean(self.dst),
            "dst_port": self.dst_port,
            "proto": clean(self.proto),
            "score": round(self.score, 1),
            "grade": clean(self.grade),
            "confidence": clean(self.confidence),
            "sample_count": self.sample_count,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "periodicity": {
                "cv": round(self.periodicity.cv, 4),
                "mean_interval": round(self.periodicity.mean_interval, 2),
                "std_interval": round(self.periodicity.std_interval, 2),
                "min_interval": round(self.periodicity.min_interval, 2),
                "max_interval": round(self.periodicity.max_interval, 2),
                "interval_grid": self.periodicity.interval_grid,
                "dominant_period": round(self.periodicity.dominant_period, 2)
                if self.periodicity.dominant_period
                else None,
                "is_periodic": self.periodicity.is_periodic,
                "is_jittered": self.periodicity.is_jittered,
                "jitter_ratio": round(self.periodicity.jitter_ratio, 3),
                "session_count": self.periodicity.session_count,
                "gap_count": self.periodicity.gap_count,
                "max_gap": round(self.periodicity.max_gap, 2),
            },
            "signals": self.signals.to_dict(),
            "mitre": techniques_for(self),
            "fingerprint": fingerprint_of(self),
        }

    @classmethod
    def from_dict(cls, d: Dict) -> "Finding":
        """Reconstruct a Finding from its serialized form (used by `report`)."""
        p = d.get("periodicity")
        if not isinstance(p, dict):
            p = {}
        periodicity = PeriodicityResult(
            sample_count=_safe_int(d.get("sample_count", 0)),
            mean_interval=_safe_float(p.get("mean_interval", 0.0)),
            std_interval=_safe_float(p.get("std_interval", 0.0)),
            min_interval=_safe_float(p.get("min_interval", 0.0)),
            max_interval=_safe_float(p.get("max_interval", 0.0)),
            interval_grid=(
                _safe_float(p["interval_grid"]) if p.get("interval_grid") not in (None, "", False) else None
            ),
            cv=_safe_float(p.get("cv", 1.0), 1.0) or 1.0,
            dominant_period=(
                _safe_float(p.get("dominant_period"))
                if p.get("dominant_period") not in (None, "", False)
                else None
            ),
            jitter_ratio=_safe_float(p.get("jitter_ratio", 0.0)),
            is_periodic=bool(p.get("is_periodic", False)),
            is_jittered=bool(p.get("is_jittered", False)),
            session_count=_safe_int(p.get("session_count", 1)) or 1,
            gap_count=_safe_int(p.get("gap_count", 0)),
            max_gap=_safe_float(p.get("max_gap", 0.0)),
        )
        signals = SignalSet(
            [
                Signal(
                    name=str(s.get("name", "")),
                    score=_safe_float(s.get("score", 0.0)),
                    weight=_safe_float(s.get("weight", 0.0)),
                    evidence=str(s.get("evidence", "")),
                    applicable=bool(s.get("applicable", True)),
                )
                for s in (d.get("signals") or [])
                if isinstance(s, dict)
            ]
        )
        first = parse_ts(d.get("first_seen")) or datetime.now(timezone.utc)
        last = parse_ts(d.get("last_seen")) or first
        port = d.get("dst_port")
        return cls(
            finding_id=str(d.get("finding_id", "BH-???")),
            src_ip=str(d.get("src_ip", "")),
            dst=str(d.get("dst", "")),
            dst_port=_port_or_none(port),
            proto=str(d.get("proto", "tcp")),
            score=_safe_float(d.get("score", 0.0)),
            grade=str(d.get("grade", "F")),
            confidence=str(d.get("confidence", "low")),
            sample_count=_safe_int(d.get("sample_count", 0)),
            first_seen=first,
            last_seen=last,
            periodicity=periodicity,
            signals=signals,
        )


def _grade(score: float) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def score_finding(
    events: List[Event],
    periodicity: PeriodicityResult,
    signals: SignalSet,
    config: Config,
    finding_counter: int = 0,
) -> Finding:
    """Build a Finding from events + periodicity + signals."""
    if not events:
        raise ValueError("score_finding requires at least one event")
    events_sorted = sorted(events, key=lambda e: e.ts)
    first = events_sorted[0].ts
    last = events_sorted[-1].ts

    # Base score from signals weighted
    base = signals.weighted_score

    # Boost: if periodicity is strong, add bonus
    if periodicity.is_periodic:
        base = min(100.0, base + 20.0)
    elif periodicity.is_jittered:
        base = min(100.0, base + 12.0)

    # Boost: if many samples, more confidence
    sample_boost = (
        min(15.0, (periodicity.sample_count - config.min_samples) * 1.5)
        if periodicity.sample_count > config.min_samples
        else 0.0
    )
    base = min(100.0, base + sample_boost)

    # Penalty: if destination is allowlisted/known, reduce score
    dst = events[0].dst
    if config.is_allowlisted(dst):
        base = base * 0.3

    score = max(0.0, min(100.0, base))

    # Confidence
    has_ioc = config.is_ioc(dst)
    has_periodic = periodicity.is_any_periodic
    if has_ioc and has_periodic:
        confidence = "high"
    elif score >= 85 and has_periodic:
        confidence = "high"
    elif score >= 70 and (has_periodic or has_ioc):
        confidence = "medium"
    elif score >= 70:
        confidence = "medium"
    else:
        confidence = "low"

    return Finding(
        finding_id=f"BH-{finding_counter:04d}",
        src_ip=events[0].src_ip,
        dst=dst,
        dst_port=events[0].dst_port,
        proto=events[0].proto,
        score=score,
        grade=_grade(score),
        confidence=confidence,
        sample_count=len(events),
        first_seen=first,
        last_seen=last,
        periodicity=periodicity,
        signals=signals,
        events=events_sorted,
    )
