"""Detection signals for beacon candidates."""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable


@dataclass(frozen=True)
class SignalResult:
    """Result of a single detection signal."""

    name: str
    score: float
    weight: float
    detail: str


def _hours_of(timestamps: Iterable[float]) -> list[int]:
    hours: list[int] = []
    for ts in timestamps:
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        hours.append(dt.hour)
    return hours


def periodicity(timestamps: list[float]) -> SignalResult:
    """Score based on regularity of inter-arrival times."""
    if len(timestamps) < 3:
        return SignalResult("periodicity", 0.0, 0.35, "not enough samples")
    deltas = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]
    mean = sum(deltas) / len(deltas)
    if mean <= 0:
        return SignalResult("periodicity", 0.0, 0.35, "invalid interval")
    variance = sum((d - mean) ** 2 for d in deltas) / len(deltas)
    std = math.sqrt(variance)
    cv = std / mean
    score = max(0.0, 1.0 - cv)
    return SignalResult("periodicity", score, 0.35, f"cv={cv:.3f}")


def jitter(timestamps: list[float]) -> SignalResult:
    """Score based on low jitter in inter-arrival times."""
    if len(timestamps) < 3:
        return SignalResult("jitter", 0.0, 0.15, "not enough samples")
    deltas = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]
    mean = sum(deltas) / len(deltas)
    if mean <= 0:
        return SignalResult("jitter", 0.0, 0.15, "invalid interval")
    variance = sum((d - mean) ** 2 for d in deltas) / len(deltas)
    std = math.sqrt(variance)
    cv = std / mean
    score = max(0.0, 1.0 - (cv * 2))
    return SignalResult("jitter", score, 0.15, f"cv={cv:.3f}")


def entropy(sizes: list[int]) -> SignalResult:
    """Score based on low size entropy."""
    if not sizes:
        return SignalResult("entropy", 0.0, 0.10, "no sizes")
    counts: dict[int, int] = defaultdict(int)
    for s in sizes:
        counts[s] += 1
    total = len(sizes)
    h = 0.0
    for c in counts.values():
        p = c / total
        h -= p * math.log2(p)
    max_h = math.log2(len(counts)) if len(counts) > 1 else 1.0
    score = max(0.0, 1.0 - (h / max_h))
    return SignalResult("entropy", score, 0.10, f"h={h:.3f}")


def time_window(timestamps: list[float]) -> SignalResult:
    """Score based on activity concentrated in a few hours."""
    if len(timestamps) < 3:
        return SignalResult("time_window", 0.0, 0.10, "not enough samples")
    hours = _hours_of(timestamps)
    counts: dict[int, int] = defaultdict(int)
    for h in hours:
        counts[h] += 1
    peak = max(counts.values())
    score = peak / len(hours)
    return SignalResult("time_window", score, 0.10, f"peak_hour_count={peak}")


def night_activity(timestamps: list[float]) -> SignalResult:
    """Score beacons active mostly outside business hours (09-18 UTC)."""
    if len(timestamps) < 3:
        return SignalResult("night_activity", 0.0, 0.04, "not enough samples")
    hours = _hours_of(timestamps)
    night = sum(1 for h in hours if h < 9 or h >= 18)
    score = night / len(hours)
    return SignalResult("night_activity", score, 0.04, f"night={night}/{len(hours)}")


def volume(sizes: list[int]) -> SignalResult:
    """Score based on consistent byte counts."""
    if not sizes:
        return SignalResult("volume", 0.0, 0.10, "no sizes")
    mean = sum(sizes) / len(sizes)
    if mean <= 0:
        return SignalResult("volume", 0.0, 0.10, "invalid size")
    variance = sum((s - mean) ** 2 for s in sizes) / len(sizes)
    std = math.sqrt(variance)
    cv = std / mean
    score = max(0.0, 1.0 - cv)
    return SignalResult("volume", score, 0.10, f"cv={cv:.3f}")


def all_signals(timestamps: list[float], sizes: list[int]) -> list[SignalResult]:
    """Run all detection signals and return results."""
    return [
        periodicity(timestamps),
        jitter(timestamps),
        entropy(sizes),
        time_window(timestamps),
        night_activity(timestamps),
        volume(sizes),
    ]
