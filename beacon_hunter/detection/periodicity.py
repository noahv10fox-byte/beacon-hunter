"""Periodicity analysis for beacon detection, including jitter-tolerant detection."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import List, Optional

from beacon_hunter.ingest.base import Event


@dataclass
class PeriodicityResult:
    """Result of periodicity analysis for a group of events."""

    sample_count: int = 0
    mean_interval: float = 0.0
    std_interval: float = 0.0
    cv: float = 1.0  # coefficient of variation (std/mean)
    min_interval: float = 0.0
    max_interval: float = 0.0
    dominant_period: Optional[float] = None
    jitter_ratio: float = 0.0  # fraction of intervals within tolerance of mean
    is_periodic: bool = False  # strict (low CV)
    is_jittered: bool = False  # periodic within jitter tolerance
    autocorr_peak: float = 0.0  # best autocorrelation value
    # Nearest "scheduler grid" the mean interval lands on (60, 300, 3600, ...),
    # when the fit is within 2%. A hint for triage, not a scoring input.
    interval_grid: Optional[float] = None
    intervals: List[float] = field(default_factory=list)
    # Session segmentation: a long gap splits the stream into sessions.
    session_count: int = 1
    session_sizes: List[int] = field(default_factory=list)
    gap_count: int = 0
    max_gap: float = 0.0

    @property
    def is_any_periodic(self) -> bool:
        return self.is_periodic or self.is_jittered

    @property
    def regularity_score(self) -> float:
        """0-100: how regular the intervals are."""
        if self.sample_count < 2:
            return 0.0
        # Base from CV
        cv_score = max(0.0, min(100.0, (1.0 - self.cv / 0.5) * 100.0)) if self.cv > 0 else 100.0
        # Jitter boost: if most intervals are close to mean, boost
        jitter_boost = self.jitter_ratio * 30.0
        # Autocorrelation boost
        autocorr_boost = self.autocorr_peak * 20.0
        return min(100.0, cv_score + jitter_boost + autocorr_boost)


#: Common beacon scheduler periods, from seconds to a day.
GRID_CANDIDATES = (
    5,
    10,
    15,
    20,
    30,
    45,
    60,
    90,
    120,
    180,
    300,
    600,
    900,
    1200,
    1800,
    3600,
    5400,
    7200,
    10800,
    14400,
    21600,
    43200,
    86400,
)


def _grid_hint(mean: float, cv: float) -> Optional[float]:
    """Return the scheduler period the mean interval matches, if any."""
    if mean <= 0 or cv > 0.35:
        return None
    for grid in GRID_CANDIDATES:
        if abs(mean - grid) / grid <= 0.02:
            return float(grid)
    return None


def segment_sessions(events, gap_factor: float = 10.0) -> List[List]:
    """Split events into sessions separated by gaps much larger than the median.

    A gap is an inter-arrival interval greater than ``gap_factor`` times the
    median interval. Events are sorted by time first. Empty input, a single
    event and streams where every timestamp is identical all yield one
    session (or none for empty input) without raising.
    """
    if not events:
        return []
    try:
        ordered = sorted(events, key=lambda e: getattr(e, "ts_epoch", e))
    except Exception:
        ordered = list(events)
    if len(ordered) < 2:
        return [list(ordered)]
    epochs = [getattr(e, "ts_epoch", e) for e in ordered]
    gaps = [epochs[i + 1] - epochs[i] for i in range(len(epochs) - 1)]
    try:
        median_gap = sorted(gaps)[len(gaps) // 2]
    except Exception:
        median_gap = 0.0
    if not median_gap or median_gap <= 0:
        return [list(ordered)]
    threshold = median_gap * float(gap_factor)
    if not (threshold > 0 and threshold != float("inf")):
        return [list(ordered)]
    sessions: List[List] = []
    current = [ordered[0]]
    gap_count = 0
    max_gap_seen = 0.0
    for i in range(1, len(ordered)):
        iv = gaps[i - 1]
        if iv > threshold:
            sessions.append(current)
            current = [ordered[i]]
            gap_count += 1
            if iv > max_gap_seen:
                max_gap_seen = iv
        else:
            current.append(ordered[i])
    if current:
        sessions.append(current)
    return sessions if sessions else [list(ordered)]


# Aliases for callers using other names.
split_sessions = segment_sessions
detect_sessions = segment_sessions


def analyze_periodicity(
    events: List[Event],
    min_samples: int = 5,
    cv_threshold: float = 0.20,
    jitter_tolerance: float = 0.20,
    jitter_min_ratio: float = 0.70,
) -> PeriodicityResult:
    """Analyze periodicity including jitter-tolerant detection."""
    # Guard against malformed config values: a huge int literal would raise
    # OverflowError in the interval arithmetic below instead of just being
    # clamped to a sane tolerance.
    try:
        jitter_tolerance = float(jitter_tolerance)
    except (TypeError, ValueError, OverflowError):
        jitter_tolerance = 0.20
    if not math.isfinite(jitter_tolerance):
        jitter_tolerance = 0.20
    jitter_tolerance = min(max(jitter_tolerance, 0.0), 0.99)
    try:
        jitter_min_ratio = float(jitter_min_ratio)
    except (TypeError, ValueError, OverflowError):
        jitter_min_ratio = 0.70
    if not math.isfinite(jitter_min_ratio):
        jitter_min_ratio = 0.70
    jitter_min_ratio = min(max(jitter_min_ratio, 0.0), 1.0)

    result = PeriodicityResult(sample_count=len(events))
    if len(events) < 2:
        return result

    # Segment into sessions separated by long gaps. If more than one session
    # exists, keep the most periodic one for scoring so a beacon that pauses
    # and resumes is not drowned by its own silence.
    sessions = segment_sessions(events)
    result.session_count = len(sessions)
    result.session_sizes = [len(sess) for sess in sessions]
    if len(sessions) > 1:
        all_gaps = []
        ordered = sorted(events, key=lambda e: e.ts_epoch)
        for i in range(len(ordered) - 1):
            all_gaps.append(ordered[i + 1].ts_epoch - ordered[i].ts_epoch)
        if all_gaps:
            median_gap = sorted(all_gaps)[len(all_gaps) // 2]
            threshold = median_gap * 10.0 if median_gap > 0 else 0.0
            big = [g for g in all_gaps if threshold > 0 and g > threshold]
            result.gap_count = len(big)
            result.max_gap = max(big) if big else 0.0

    chosen_events = events
    if len(sessions) > 1:
        best_session = None
        best_cv = None
        for sess in sessions:
            if len(sess) < max(2, min_samples):
                continue
            sess_ts = sorted(e.ts_epoch for e in sess)
            ivs = [sess_ts[i + 1] - sess_ts[i] for i in range(len(sess_ts) - 1)]
            if not ivs:
                continue
            m = sum(ivs) / len(ivs)
            if m <= 0:
                continue
            v = sum((x - m) ** 2 for x in ivs) / len(ivs)
            cv = (v**0.5) / m
            if best_cv is None or cv < best_cv:
                best_cv = cv
                best_session = sess
        if (
            best_session is not None
            and best_cv is not None
            and (result.cv is None or best_cv < result.cv)
        ):
            chosen_events = best_session

    ts_sorted = sorted(e.ts_epoch for e in chosen_events)
    result.sample_count = len(chosen_events)
    intervals = [ts_sorted[i + 1] - ts_sorted[i] for i in range(len(ts_sorted) - 1)]
    result.intervals = intervals

    n = len(intervals)
    mean = sum(intervals) / n
    variance = sum((x - mean) ** 2 for x in intervals) / n
    std = math.sqrt(variance)

    result.mean_interval = mean
    result.std_interval = std
    result.cv = (std / mean) if mean > 0 else 1.0
    result.min_interval = min(intervals)
    result.max_interval = max(intervals)
    result.dominant_period = mean
    result.interval_grid = _grid_hint(mean, result.cv)

    # Jitter ratio: fraction of intervals within +/-tolerance of mean
    if mean > 0:
        lo = mean * (1 - jitter_tolerance)
        hi = mean * (1 + jitter_tolerance)
        within = sum(1 for iv in intervals if lo <= iv <= hi)
        result.jitter_ratio = within / n

    # Autocorrelation: find best repeating lag (1..n//2)
    if n >= 4:
        best = 0.0
        for lag in range(1, n // 2 + 1):
            # Pearson correlation between intervals[0:n-lag] and intervals[lag:n]
            a = intervals[: n - lag]
            b = intervals[lag:]
            if len(a) < 2:
                continue
            ma = sum(a) / len(a)
            mb = sum(b) / len(b)
            cov = sum((x - ma) * (y - mb) for x, y in zip(a, b))
            va = math.sqrt(sum((x - ma) ** 2 for x in a))
            vb = math.sqrt(sum((y - mb) ** 2 for y in b))
            if va > 0 and vb > 0:
                corr = cov / (va * vb)
                if corr > best:
                    best = corr
        result.autocorr_peak = max(0.0, best)

    # Strict periodic: low CV
    if result.sample_count >= min_samples and result.cv <= cv_threshold:
        result.is_periodic = True

    # Jittered periodic: enough intervals within tolerance OR strong autocorrelation
    if result.sample_count >= min_samples and (
        result.jitter_ratio >= jitter_min_ratio or result.autocorr_peak >= 0.6
    ):
        result.is_jittered = True

    return result
