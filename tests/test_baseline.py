"""Tests for baseline learning."""

from datetime import datetime, timedelta, timezone

from beacon_hunter.baseline.baseline import Baseline, build_baseline
from beacon_hunter.ingest.base import Event


def test_build_baseline():
    base = datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)
    events = []
    for i in range(10):
        events.append(
            Event(
                ts=base + timedelta(seconds=i * 60),
                src_ip="10.0.0.1",
                dst="evil.com",
                dst_port=443,
                proto="tcp",
                bytes_sent=100,
                bytes_received=50,
                user_agent="python-requests",
            )
        )
    for i in range(5):
        events.append(
            Event(
                ts=base + timedelta(seconds=i * 300),
                src_ip="10.0.0.1",
                dst="www.google.com",
                dst_port=443,
                proto="tcp",
                bytes_sent=5000,
                bytes_received=20000,
                user_agent="Mozilla/5.0",
            )
        )
    b = build_baseline(events, window_days=7)
    assert "evil.com" in b.known_destinations
    assert "www.google.com" in b.known_destinations
    assert "python-requests" in b.known_user_agents
    assert b.typical_interval_for("evil.com") is not None
    assert b.typical_volume_for("evil.com") is not None


def test_baseline_save_load(tmp_path):
    base = datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)
    events = [
        Event(
            ts=base,
            src_ip="10.0.0.1",
            dst="evil.com",
            dst_port=443,
            proto="tcp",
            bytes_sent=100,
            user_agent="ua",
        )
    ]
    b = build_baseline(events, window_days=7)
    path = str(tmp_path / "baseline.json")
    b.save(path)
    loaded = Baseline.load(path)
    assert "evil.com" in loaded.known_destinations
    assert loaded.window_days == 7


def test_baseline_is_known():
    base = datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)
    events = [Event(ts=base, src_ip="10.0.0.1", dst="evil.com", dst_port=443, proto="tcp")]
    b = build_baseline(events, window_days=7)
    assert b.is_known_destination("evil.com") is True
    assert b.is_known_destination("unknown.com") is False
    assert b.is_known_ua(None) is True
