"""Tests for periodicity analysis."""

from datetime import datetime, timedelta, timezone

from beacon_hunter.detection.periodicity import analyze_periodicity
from beacon_hunter.ingest.base import Event


def _make_events(interval_sec, count, src="10.0.0.1", dst="evil.com", port=443):
    base = datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)
    return [
        Event(
            ts=base + timedelta(seconds=i * interval_sec),
            src_ip=src,
            dst=dst,
            dst_port=port,
            proto="tcp",
        )
        for i in range(count)
    ]


def test_perfectly_periodic():
    events = _make_events(60, 20)
    result = analyze_periodicity(events, min_samples=5)
    assert result.sample_count == 20
    assert result.cv < 0.01
    assert result.is_periodic is True
    assert result.mean_interval == 60.0


def test_irregular_not_periodic():
    import random

    random.seed(42)
    base = datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)
    events = []
    t = 0
    for _i in range(20):
        t += random.randint(10, 300)
        events.append(
            Event(
                ts=base + timedelta(seconds=t),
                src_ip="10.0.0.1",
                dst="random.com",
                dst_port=443,
                proto="tcp",
            )
        )
    result = analyze_periodicity(events, min_samples=5)
    assert result.is_periodic is False


def test_too_few_samples():
    events = _make_events(60, 3)
    result = analyze_periodicity(events, min_samples=5)
    assert result.is_periodic is False


def test_single_event():
    events = _make_events(60, 1)
    result = analyze_periodicity(events, min_samples=5)
    assert result.sample_count == 1
    assert result.is_periodic is False


def test_empty():
    result = analyze_periodicity([], min_samples=5)
    assert result.sample_count == 0
    assert result.is_periodic is False


def test_regularity_score():
    events = _make_events(60, 20)
    result = analyze_periodicity(events, min_samples=5)
    assert result.regularity_score > 90


def test_segment_sessions_edge_cases():
    from datetime import datetime, timedelta, timezone

    from beacon_hunter.detection.periodicity import segment_sessions
    from beacon_hunter.ingest.base import Event

    # no traffic
    assert segment_sessions([]) == []

    # two packets -> one session
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = [
        Event(ts=base, src_ip="10.0.0.1", dst="d", dst_port=443),
        Event(ts=base + timedelta(seconds=60), src_ip="10.0.0.1", dst="d", dst_port=443),
    ]
    sessions = segment_sessions(events)
    assert len(sessions) == 1
    assert len(sessions[0]) == 2

    # equal timestamps -> one session, no crash
    events2 = [
        Event(ts=base, src_ip="10.0.0.1", dst="d", dst_port=443),
        Event(ts=base, src_ip="10.0.0.1", dst="d", dst_port=443),
    ]
    sessions2 = segment_sessions(events2)
    assert len(sessions2) == 1

    # single destination still works
    events3 = [
        Event(ts=base + timedelta(seconds=60 * i), src_ip="10.0.0.1", dst="d", dst_port=443)
        for i in range(5)
    ]
    assert len(segment_sessions(events3)) == 1
