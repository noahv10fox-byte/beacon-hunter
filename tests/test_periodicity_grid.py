"""Periodicity metadata: interval range and scheduler-grid hint."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from beacon_hunter.detection.periodicity import analyze_periodicity
from beacon_hunter.ingest.base import Event

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _events(step: float, n: int = 20) -> list:
    return [
        Event(
            ts=BASE + timedelta(seconds=step * i), src_ip="10.0.0.5", dst="d.example", dst_port=443
        )
        for i in range(n)
    ]


def test_exact_grid_is_detected():
    r = analyze_periodicity(_events(60))
    assert r.interval_grid == 60.0
    assert r.min_interval == 60.0 and r.max_interval == 60.0
    assert r.is_periodic is True


def test_rounded_grid_candidate():
    assert analyze_periodicity(_events(300)).interval_grid == 300.0
    assert analyze_periodicity(_events(3600, n=6)).interval_grid == 3600.0


def test_non_grid_interval_has_no_hint():
    assert analyze_periodicity(_events(63)).interval_grid is None


def test_irregular_intervals_have_no_hint():
    events = []
    t = BASE
    for step in (61, 5, 900, 30, 77, 120, 9, 240, 61, 18):
        t += timedelta(seconds=step)
        events.append(Event(ts=t, src_ip="10.0.0.5", dst="d.example", dst_port=443))
    r = analyze_periodicity(events)
    assert r.interval_grid is None
    assert r.cv > 0.35


def test_grid_and_range_are_serialized():
    from beacon_hunter.detection.scoring import Finding, _grade
    from beacon_hunter.detection.signals import SignalSet

    r = analyze_periodicity(_events(60))
    f = Finding(
        finding_id="BH-0001",
        src_ip="10.0.0.5",
        dst="d.example",
        dst_port=443,
        proto="tcp",
        score=80.0,
        grade=_grade(80.0),
        confidence="high",
        sample_count=20,
        first_seen=BASE,
        last_seen=BASE,
        periodicity=r,
        signals=SignalSet(),
    )
    d = f.to_dict()
    assert d["periodicity"]["interval_grid"] == 60.0
    assert d["periodicity"]["min_interval"] == 60.0
    restored = Finding.from_dict(d)
    assert restored.periodicity.interval_grid == 60.0
    assert restored.periodicity.max_interval == 60.0
