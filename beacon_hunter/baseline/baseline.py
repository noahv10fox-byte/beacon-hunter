"""Baseline learning: what is normal in this environment."""

from __future__ import annotations

import json
import math
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set

from beacon_hunter.ingest.base import Event


def _finite(value) -> Optional[float]:
    """Return a finite float, or None for non-numeric/NaN/inf values."""
    try:
        v = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return v if math.isfinite(v) else None


def _str_set(value) -> Set[str]:
    """Coerce an arbitrary JSON value into a set of non-empty lowercase strings."""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple, set)):
        return set()
    return {str(v).lower() for v in value if v is not None and str(v).strip()}


@dataclass
class Baseline:
    """Learned normal traffic patterns from authorized historical telemetry."""

    known_destinations: Set[str] = field(default_factory=set)
    known_user_agents: Set[str] = field(default_factory=set)
    typical_intervals: Dict[str, float] = field(default_factory=dict)  # dst -> mean seconds
    typical_volume: Dict[str, float] = field(default_factory=dict)  # dst -> mean bytes/event
    # Per-source known destinations: supports "new destination from this host" signal
    src_known_dsts: Dict[str, Set[str]] = field(default_factory=lambda: defaultdict(set))
    window_days: int = 7
    learned_at: Optional[datetime] = None

    def is_known_destination(self, dst: str) -> bool:
        return (dst or "").lower() in self.known_destinations

    def is_known_for_source(self, src_ip: str, dst: str) -> bool:
        """Was this destination seen before for this specific source?"""
        known = self.src_known_dsts.get(src_ip)
        if not known:
            # No per-source data; fall back to global
            return self.is_known_destination(dst)
        return (dst or "").lower() in known

    def typical_interval_for(self, dst: str) -> Optional[float]:
        return self.typical_intervals.get((dst or "").lower())

    def typical_volume_for(self, dst: str) -> Optional[float]:
        return self.typical_volume.get((dst or "").lower())

    def is_known_ua(self, ua: Optional[str]) -> bool:
        if ua is None:
            return True
        return ua in self.known_user_agents

    def save(self, path: str) -> None:
        data = {
            "known_destinations": sorted(self.known_destinations),
            "known_user_agents": sorted(self.known_user_agents),
            "typical_intervals": self.typical_intervals,
            "typical_volume": self.typical_volume,
            "src_known_dsts": {k: sorted(v) for k, v in self.src_known_dsts.items()},
            "window_days": self.window_days,
            "learned_at": self.learned_at.isoformat() if self.learned_at else None,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    @classmethod
    def load(cls, path: str) -> "Baseline":
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError("baseline must be a JSON object")
        b = cls()
        # Every field is validated: baseline files are operator-supplied input and
        # may be corrupted or hand-edited, so a bad value must not crash analysis.
        b.known_destinations = _str_set(data.get("known_destinations"))
        b.known_user_agents = _str_set(data.get("known_user_agents"))

        intervals = data.get("typical_intervals")
        if isinstance(intervals, dict):
            for k, v in intervals.items():
                fv = _finite(v)
                if fv is not None and isinstance(k, str):
                    b.typical_intervals[k.lower()] = fv

        volumes = data.get("typical_volume")
        if isinstance(volumes, dict):
            for k, v in volumes.items():
                fv = _finite(v)
                if fv is not None and isinstance(k, str):
                    b.typical_volume[k.lower()] = fv

        # Backward compat: accept old key name
        src_map = data.get("src_known_dsts") or data.get("src_dst_map") or {}
        if isinstance(src_map, dict):
            for k, v in src_map.items():
                if isinstance(k, str):
                    b.src_known_dsts[k] = _str_set(v)

        wd = _finite(data.get("window_days", 7))
        b.window_days = int(wd) if wd is not None and wd > 0 else 7
        la = data.get("learned_at")
        if isinstance(la, str) and la:
            try:
                b.learned_at = datetime.fromisoformat(la.replace("Z", "+00:00"))
            except ValueError:
                b.learned_at = None
        return b


def build_baseline(events: List[Event], window_days: int = 7) -> Baseline:
    """Learn a baseline from historical telemetry events."""
    baseline = Baseline(window_days=window_days, learned_at=datetime.now(timezone.utc))
    by_dst: Dict[str, List[Event]] = defaultdict(list)
    for e in events:
        by_dst[e.dst].append(e)

    for dst, evs in by_dst.items():
        dst_l = (dst or "").lower()
        baseline.known_destinations.add(dst_l)
        ts_sorted = sorted(e.ts_epoch for e in evs)
        if len(ts_sorted) >= 2:
            intervals = [ts_sorted[i + 1] - ts_sorted[i] for i in range(len(ts_sorted) - 1)]
            if intervals:
                baseline.typical_intervals[dst_l] = sum(intervals) / len(intervals)
        volumes = [e.bytes_sent + e.bytes_received for e in evs]
        if volumes:
            baseline.typical_volume[dst_l] = sum(volumes) / len(volumes)
        for e in evs:
            if e.user_agent:
                baseline.known_user_agents.add(e.user_agent)
            baseline.src_known_dsts[e.src_ip].add(dst_l)

    return baseline
