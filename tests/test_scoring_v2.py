"""Scoring quality: missing context must not penalise a strong beacon."""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import analyze_periodicity
from beacon_hunter.detection.scoring import Finding, score_finding
from beacon_hunter.detection.signals import Signal, SignalSet, compute_signals
from beacon_hunter.ingest.base import Event

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _detect(events, config=None):
    cfg = config or Config()
    p = analyze_periodicity(
        events,
        min_samples=cfg.min_samples,
        cv_threshold=cfg.periodicity_cv_threshold,
        jitter_tolerance=cfg.jitter_tolerance,
        jitter_min_ratio=cfg.jitter_min_ratio,
    )
    ss = compute_signals(events, p, cfg, None)
    return score_finding(events, p, ss, cfg)


def test_perfect_beacon_is_high_confidence():
    events = [
        Event(
            ts=BASE + timedelta(seconds=60 * i),
            src_ip="10.0.0.5",
            dst="203.0.113.9",
            dst_port=443,
            bytes_sent=120,
            bytes_received=80,
        )
        for i in range(40)
    ]
    f = _detect(events)
    assert f.score >= 85, f.score
    assert f.confidence == "high", (f.score, f.confidence)
    assert f.grade in {"A", "B"}


def test_inapplicable_signals_are_excluded_from_the_average():
    ss = SignalSet(
        [
            Signal("periodicity", 100.0, 0.5, "perfect"),
            Signal("volume_anomaly", 0.0, 0.5, "no baseline", applicable=False),
        ]
    )
    assert ss.weighted_score == 100.0


def test_random_traffic_stays_low_and_low_confidence():
    rng = random.Random(11)
    ts = BASE
    events = []
    for _ in range(60):
        ts += timedelta(seconds=rng.randint(5, 900))
        events.append(
            Event(
                ts=ts,
                src_ip="10.0.0.8",
                dst="151.101.1.69",
                dst_port=443,
                bytes_sent=9000,
                bytes_received=120000,
            )
        )
    f = _detect(events)
    assert f.score < 50, f.score
    assert f.confidence == "low", (f.score, f.confidence)


def test_applicable_flag_survives_roundtrip():
    f = _detect(
        [
            Event(
                ts=BASE + timedelta(seconds=60 * i),
                src_ip="10.0.0.5",
                dst="d.example",
                dst_port=443,
            )
            for i in range(10)
        ]
    )
    d = f.to_dict()
    assert all("applicable" in s for s in d["signals"])
    restored = Finding.from_dict(d)
    assert abs(restored.score - f.score) < 0.05
    assert [s.applicable for s in restored.signals.signals] == [
        s.applicable for s in f.signals.signals
    ]
